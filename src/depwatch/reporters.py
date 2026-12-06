"""Terminal, JSON, and SARIF v2.1.0 reporters for depwatch."""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from depwatch import __version__
from depwatch.models import AnalysisReport

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)

_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|.)")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _sanitize_text(value: str, escape_markup: bool = True) -> str:
    """Strip ANSI/control sequences and optionally escape Rich markup."""
    cleaned = _ANSI_RE.sub("", value)
    cleaned = _CONTROL_RE.sub("", cleaned)
    return escape(cleaned) if escape_markup else cleaned


def render_terminal(report: AnalysisReport, console: Console | None = None) -> None:
    """Render a human-readable summary report to the terminal using Rich."""
    out = console or Console()
    escape_markup = getattr(out, "_markup", True)
    out.print(f"\n[bold]depwatch v{__version__}[/bold] — AST Impact & Supply-Chain Report")
    out.print(f"  Old:  {_sanitize_text(report.old_path, escape_markup)}")
    out.print(f"  New:  {_sanitize_text(report.new_path, escape_markup)}")
    if report.repo_path:
        out.print(f"  Repo: {_sanitize_text(report.repo_path, escape_markup)}")

    out.print(
        f"\nSummary: [bold red]{len(report.breaking_changes)}[/bold red] breaking change(s), "
        f"[bold yellow]{len(report.impacted_sites)}[/bold yellow] impacted site(s), "
        f"[bold magenta]{len(report.new_capabilities)}[/bold magenta] new capability flag(s)\n"
    )

    if report.breaking_changes:
        table = Table(title="Breaking Changes", show_lines=False)
        table.add_column("Kind", style="red")
        table.add_column("Symbol", style="cyan")
        table.add_column("Location")
        table.add_column("Detail")
        for ch in report.breaking_changes:
            table.add_row(
                _sanitize_text(ch.kind, escape_markup),
                _sanitize_text(ch.symbol_name, escape_markup),
                _sanitize_text(f"{ch.old_file}:{ch.old_line}", escape_markup),
                _sanitize_text(ch.detail, escape_markup),
            )
        out.print(table)
        out.print()

    if report.impacted_sites:
        table = Table(title="Impacted Consumer Sites", show_lines=False)
        table.add_column("Type", style="yellow")
        table.add_column("Location", style="cyan")
        table.add_column("Symbol")
        table.add_column("Snippet")
        for site in report.impacted_sites:
            table.add_row(
                _sanitize_text(site.site_type, escape_markup),
                _sanitize_text(f"{site.file_path}:{site.line}", escape_markup),
                _sanitize_text(site.change.symbol_name, escape_markup),
                _sanitize_text(site.snippet, escape_markup),
            )
        out.print(table)
        out.print()

    if report.new_capabilities:
        table = Table(title="Newly Introduced Supply-Chain Capabilities", show_lines=False)
        table.add_column("Category", style="magenta")
        table.add_column("API", style="red")
        table.add_column("Location", style="cyan")
        table.add_column("Snippet")
        for cap in report.new_capabilities:
            table.add_row(
                _sanitize_text(cap.category, escape_markup),
                _sanitize_text(cap.api_name, escape_markup),
                _sanitize_text(f"{cap.file_path}:{cap.line}", escape_markup),
                _sanitize_text(cap.snippet, escape_markup),
            )
        out.print(table)
        out.print()


def render_json(report: AnalysisReport) -> str:
    """Serialize an AnalysisReport to formatted JSON."""
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "tool": {"name": "depwatch", "version": __version__},
        "old_path": report.old_path,
        "new_path": report.new_path,
        "repo_path": report.repo_path,
        "summary": {
            "breaking_changes": len(report.breaking_changes),
            "impacted_sites": len(report.impacted_sites),
            "new_capabilities": len(report.new_capabilities),
        },
        "breaking_changes": [asdict(c) for c in report.breaking_changes],
        "impacted_sites": [asdict(s) for s in report.impacted_sites],
        "new_capabilities": [asdict(f) for f in report.new_capabilities],
    }
    return json.dumps(payload, indent=2)


def render_sarif(report: AnalysisReport) -> str:
    """Serialize an AnalysisReport to SARIF v2.1.0 JSON."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def ensure_rule(rule_id: str, description: str, level: str) -> None:
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": description},
                "defaultConfiguration": {"level": level},
            }

    for ch in report.breaking_changes:
        rule_id = f"depwatch/{ch.kind}"
        ensure_rule(rule_id, f"API breaking change: {ch.kind}", ch.severity)
        results.append(
            {
                "ruleId": rule_id,
                "level": ch.severity,
                "message": {"text": ch.detail},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": ch.old_file},
                            "region": {"startLine": max(1, ch.old_line)},
                        }
                    }
                ],
            }
        )

    for site in report.impacted_sites:
        rule_id = f"depwatch/impacted_{site.site_type}"
        ensure_rule(rule_id, f"Consumer {site.site_type} impacted by breaking change", "error")
        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": f"{site.reason} ({site.snippet})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": site.file_path},
                            "region": {
                                "startLine": max(1, site.line),
                                "startColumn": max(1, site.column),
                            },
                        }
                    }
                ],
            }
        )

    for cap in report.new_capabilities:
        rule_id = f"depwatch/capability_{cap.category}"
        ensure_rule(
            rule_id,
            f"Newly introduced supply-chain capability: {cap.category}",
            cap.severity,
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": cap.severity,
                "message": {
                    "text": f"New {cap.category} capability '{cap.api_name}': {cap.snippet}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": cap.file_path},
                            "region": {
                                "startLine": max(1, cap.line),
                                "startColumn": max(1, cap.column),
                            },
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "depwatch",
                        "version": __version__,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
