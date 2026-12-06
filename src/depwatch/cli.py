"""Typer CLI entrypoint for depwatch."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from depwatch.capability_scanner import diff_capabilities, scan_capabilities
from depwatch.diff_engine import analyze_path, diff_analyses
from depwatch.impact_tracer import trace_impact
from depwatch.models import AnalysisReport
from depwatch.reporters import render_json, render_sarif, render_terminal


class OutputFormat(StrEnum):
    """Supported report output formats."""

    TERMINAL = "terminal"
    JSON = "json"
    SARIF = "sarif"


app = typer.Typer(
    name="depwatch",
    help="AST-Level Breaking-Change & Supply-Chain Impact Analyzer.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """AST-Level Breaking-Change & Supply-Chain Impact Analyzer."""


def _validate_existing_path(path: Path, label: str) -> None:
    if not path.exists():
        typer.secho(f"Error: {label} path does not exist: {path}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)


def _emit_report(report: AnalysisReport, fmt: OutputFormat, out: Path | None) -> None:
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)

    if fmt == OutputFormat.JSON:
        rendered = render_json(report)
    elif fmt == OutputFormat.SARIF:
        rendered = render_sarif(report)
    else:
        if out is not None:
            with out.open("w", encoding="utf-8") as fh:
                render_terminal(report, console=Console(file=fh, force_terminal=False))
        else:
            render_terminal(report)
        return

    if out is not None:
        out.write_text(rendered + "\n", encoding="utf-8")
    else:
        typer.echo(rendered)


@app.command("diff")
def diff_cmd(
    old_path: Annotated[Path, typer.Argument(help="Path to old dependency/module version.")],
    new_path: Annotated[Path, typer.Argument(help="Path to new dependency/module version.")],
    repo: Annotated[
        Path | None,
        typer.Option(
            "--repo", help="Consumer repository path to trace impacted call/import sites."
        ),
    ] = None,
    fmt: Annotated[
        OutputFormat,
        typer.Option("--format", help="Output format: terminal, json, or sarif."),
    ] = OutputFormat.TERMINAL,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Write report to file instead of stdout."),
    ] = None,
    fail_on_breaking: Annotated[
        bool,
        typer.Option(
            "--fail-on-breaking", help="Exit with code 1 if breaking changes are detected."
        ),
    ] = False,
    fail_on_capability: Annotated[
        bool,
        typer.Option(
            "--fail-on-capability",
            help="Exit with code 1 if new supply-chain capabilities are detected.",
        ),
    ] = False,
) -> None:
    """Compare OLD_PATH and NEW_PATH for breaking changes, impact, and new capabilities."""
    _validate_existing_path(old_path, "old")
    _validate_existing_path(new_path, "new")
    if repo is not None:
        _validate_existing_path(repo, "repo")

    old_analysis = analyze_path(old_path)
    new_analysis = analyze_path(new_path)
    breaking_changes = diff_analyses(old_analysis, new_analysis)

    impacted_sites = ()
    if repo is not None and breaking_changes:
        repo_analysis = analyze_path(repo)
        impacted_sites = trace_impact(repo_analysis, breaking_changes)

    new_capabilities = diff_capabilities(old_path, new_path)

    report = AnalysisReport(
        old_path=str(old_path),
        new_path=str(new_path),
        repo_path=str(repo) if repo is not None else None,
        breaking_changes=breaking_changes,
        impacted_sites=impacted_sites,
        new_capabilities=new_capabilities,
    )
    _emit_report(report, fmt, out)

    should_fail = (fail_on_breaking and bool(breaking_changes)) or (
        fail_on_capability and bool(new_capabilities)
    )
    if should_fail:
        raise typer.Exit(code=1)


@app.command("scan")
def scan_cmd(
    target_path: Annotated[
        Path, typer.Argument(help="Path to scan for supply-chain capabilities.")
    ],
    fmt: Annotated[
        OutputFormat,
        typer.Option("--format", help="Output format: terminal, json, or sarif."),
    ] = OutputFormat.TERMINAL,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Write report to file instead of stdout."),
    ] = None,
    fail_on_capability: Annotated[
        bool,
        typer.Option(
            "--fail-on-capability",
            help="Exit with code 1 if capabilities are detected.",
        ),
    ] = False,
) -> None:
    """Scan TARGET_PATH for high-risk supply-chain capabilities."""
    _validate_existing_path(target_path, "target")
    findings = scan_capabilities(target_path)
    report = AnalysisReport(
        old_path=str(target_path),
        new_path=str(target_path),
        repo_path=None,
        breaking_changes=(),
        impacted_sites=(),
        new_capabilities=findings,
    )
    _emit_report(report, fmt, out)
    if fail_on_capability and findings:
        raise typer.Exit(code=1)
