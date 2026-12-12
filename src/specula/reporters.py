"""Sanitized report renderers for Terminal (Rich), Markdown, and JSON."""

from __future__ import annotations

from collections import defaultdict

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from specula.models import AuditReport, PriorityTier

PRIORITY_ORDER = (
    PriorityTier.P1_CRITICAL,
    PriorityTier.P2_HIGH,
    PriorityTier.P3_MEDIUM,
    PriorityTier.P4_LOW,
    PriorityTier.P5_MINIMAL,
)

GRADE_STYLE: dict[str, str] = {
    "A": "bold green",
    "B": "bold cyan",
    "C": "bold yellow",
    "D": "bold orange1",
    "F": "bold red",
}


class MarkdownReporter:
    """Renders an AuditReport into a clean, secret-free GitHub-flavored Markdown document."""

    def render(self, report: AuditReport, *, only_breached: bool = False) -> str:
        s = report.summary
        lines: list[str] = [
            "# Specula Vault Security Assessment",
            "",
            f"- **Source:** `{report.source_name}` ({'Encrypted JSON' if report.was_encrypted else 'Unencrypted JSON'})",
            f"- **Generated:** `{report.generated_at.strftime('%Y-%m-%d %H:%M UTC')}`",
            f"- **Security Score:** **{s.security_score}/100 (Grade {s.grade})**",
            "- **Zero-Exposure Mode:** Passwords and full hashes are never stored or printed.",
            "",
            "## Summary",
            "",
            "| Metric | Count |",
            "|---|---:|",
            f"| Total vault items | {s.total_items} |",
            f"| Logins checked | {s.logins_checked} ({s.unique_passwords} unique passwords) |",
            f"| Breached logins (HIBP k-Anonymity) | {s.breached_count if s.hibp_checked else 'Skipped (offline)'} |",
        ]
        if not only_breached:
            lines.extend(
                [
                    f"| Weak passwords (zxcvbn) | {s.weak_count} |",
                    f"| Reused password groups | {s.reused_group_count} ({s.reused_item_count} logins) |",
                    f"| High-priority logins missing 2FA | {s.missing_2fa_high_priority_count} |",
                    f"| Non-LAN plaintext `http://` URIs | {s.insecure_uri_count} |",
                ]
            )
        if s.hibp_errors:
            lines.append(f"| HIBP lookup errors | {s.hibp_errors} |")
        lines.append("")

        # Breached section
        lines.append(f"## Breached Passwords ({len(report.breached)})")
        lines.append("")
        if not report.breached:
            lines.append("No breached passwords detected.")
            lines.append("")
        else:
            by_tier: dict[PriorityTier, list] = defaultdict(list)
            for item in report.breached:
                by_tier[item.priority].append(item)
            for tier in PRIORITY_ORDER:
                items = by_tier.get(tier)
                if not items:
                    continue
                lines.append(f"### {tier.label} ({len(items)})")
                lines.append("")
                lines.append("| Folder | Item | Username | Breaches | 2FA |")
                lines.append("|---|---|---|---:|:---:|")
                for b in items:
                    user = f"`{b.username}`" if b.username else "*(none)*"
                    totp = "Yes" if b.has_totp else "No"
                    lines.append(
                        f"| `{b.folder}` | {b.name} | {user} | {b.breach_count:,} | {totp} |"
                    )
                lines.append("")

        if only_breached:
            return "\n".join(lines).rstrip() + "\n"

        # Weak passwords
        if report.weak:
            lines.append(f"## Weak Passwords ({len(report.weak)})")
            lines.append("")
            lines.append(
                "| Priority | Folder | Item | Username | Score | Est. Crack Time | Feedback |"
            )
            lines.append("|:---:|---|---|---|:---:|---|---|")
            for w in report.weak:
                user = f"`{w.username}`" if w.username else "*(none)*"
                lines.append(
                    f"| {w.priority.value} | `{w.folder}` | {w.name} | {user} | {w.score}/4 | {w.crack_time_display} | {w.feedback} |"
                )
            lines.append("")

        # Reused passwords
        if report.reused:
            lines.append(f"## Reused Password Groups ({len(report.reused)})")
            lines.append("")
            lines.append("| Group | Reused | Highest Priority | Breached | Affected Items |")
            lines.append("|---|---:|:---:|:---:|---|")
            for g in report.reused:
                sample = ", ".join(f"{it.name} (`{it.folder}`)" for it in g.items[:5])
                if len(g.items) > 5:
                    sample += f", *+{len(g.items) - 5} more*"
                lines.append(
                    f"| `{g.group_id}` | {g.reuse_count}x | {g.highest_priority.value} | {'Yes' if g.is_breached else 'No'} | {sample} |"
                )
            lines.append("")

        # Missing 2FA
        if report.missing_2fa:
            lines.append(f"## High-Priority Logins Missing 2FA ({len(report.missing_2fa)})")
            lines.append("")
            lines.append("| Priority | Folder | Item | Username |")
            lines.append("|:---:|---|---|---|")
            for m in report.missing_2fa:
                user = f"`{m.username}`" if m.username else "*(none)*"
                lines.append(f"| {m.priority.value} | `{m.folder}` | {m.name} | {user} |")
            lines.append("")

        # Insecure HTTP URIs
        if report.insecure_uris:
            lines.append(f"## Plaintext `http://` URIs ({len(report.insecure_uris)})")
            lines.append("")
            lines.append("| Priority | Folder | Item | Plaintext Hosts |")
            lines.append("|:---:|---|---|---|")
            for u in report.insecure_uris:
                hosts = ", ".join(f"`{h}`" for h in u.insecure_hosts)
                lines.append(f"| {u.priority.value} | `{u.folder}` | {u.name} | {hosts} |")
            lines.append("")

        return "\n".join(lines).rstrip() + "\n"


class JsonReporter:
    """Renders an AuditReport as strictly sanitized pretty-printed JSON."""

    def render(self, report: AuditReport) -> str:
        return report.model_dump_json(indent=2) + "\n"


class TerminalReporter:
    """Renders an AuditReport to the terminal using Rich."""

    def __init__(self, console: Console | None = None) -> None:
        self._console = console or Console()

    def render(self, report: AuditReport, *, only_breached: bool = False) -> None:
        s = report.summary
        grade_style = GRADE_STYLE.get(s.grade, "bold white")
        header = (
            f"[bold]Source:[/bold] {report.source_name}  |  "
            f"[bold]Logins Checked:[/bold] {s.logins_checked} ({s.unique_passwords} unique)\n"
            f"[bold]Security Score:[/bold] [{grade_style}]{s.security_score}/100 (Grade {s.grade})[/{grade_style}]  |  "
            f"[bold]Breached:[/bold] {s.breached_count if s.hibp_checked else 'skipped'}"
        )
        if not only_breached:
            header += (
                f"  |  [bold]Weak:[/bold] {s.weak_count}"
                f"  |  [bold]Reused Groups:[/bold] {s.reused_group_count}"
                f"  |  [bold]No 2FA (P1/P2):[/bold] {s.missing_2fa_high_priority_count}"
                f"  |  [bold]HTTP URIs:[/bold] {s.insecure_uri_count}"
            )
        self._console.print(
            Panel(header, title="Specula Vault Security Assessment", border_style="cyan")
        )

        if report.breached:
            table = Table(title=f"Breached Passwords ({len(report.breached)})", show_lines=False)
            table.add_column("Priority", style="bold red")
            table.add_column("Folder", style="cyan")
            table.add_column("Item")
            table.add_column("Username", style="dim")
            table.add_column("Breaches", justify="right")
            table.add_column("2FA", justify="center")
            for b in report.breached:
                table.add_row(
                    b.priority.value,
                    b.folder,
                    b.name,
                    b.username or "-",
                    f"{b.breach_count:,}",
                    "Yes" if b.has_totp else "No",
                )
            self._console.print(table)
        else:
            self._console.print("[green]No breached passwords found.[/green]")

        if only_breached:
            return

        if report.weak:
            wtable = Table(title=f"Weak Passwords ({len(report.weak)})")
            wtable.add_column("Priority", style="bold yellow")
            wtable.add_column("Folder", style="cyan")
            wtable.add_column("Item")
            wtable.add_column("Score", justify="center")
            wtable.add_column("Crack Time")
            wtable.add_column("Feedback")
            for w in report.weak[:30]:
                wtable.add_row(
                    w.priority.value,
                    w.folder,
                    w.name,
                    f"{w.score}/4",
                    w.crack_time_display,
                    w.feedback,
                )
            if len(report.weak) > 30:
                wtable.caption = f"Showing first 30 of {len(report.weak)} weak logins. Use --format markdown -o report.md for the full list."
            self._console.print(wtable)

        if report.reused:
            rtable = Table(title=f"Reused Password Groups ({len(report.reused)})")
            rtable.add_column("Group", style="bold")
            rtable.add_column("Reused", justify="right")
            rtable.add_column("Priority", justify="center")
            rtable.add_column("Breached", justify="center")
            rtable.add_column("Sample Items")
            for g in report.reused[:20]:
                sample = ", ".join(it.name for it in g.items[:4])
                if len(g.items) > 4:
                    sample += f" (+{len(g.items) - 4})"
                rtable.add_row(
                    g.group_id,
                    f"{g.reuse_count}x",
                    g.highest_priority.value,
                    "Yes" if g.is_breached else "No",
                    sample,
                )
            self._console.print(rtable)
