"""Tests for JSON, SARIF v2.1.0, and terminal reporters."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

from rich.console import Console

from depwatch.capability_scanner import diff_capabilities
from depwatch.diff_engine import analyze_path, diff_analyses
from depwatch.impact_tracer import trace_impact
from depwatch.models import AnalysisReport, BreakingChange, ImpactedSite
from depwatch.reporters import SARIF_SCHEMA, render_json, render_sarif, render_terminal


def _build_report(py_sample_project: tuple[Path, Path, Path]) -> AnalysisReport:
    old_dep, new_dep, repo = py_sample_project
    changes = diff_analyses(analyze_path(old_dep), analyze_path(new_dep))
    impacts = trace_impact(analyze_path(repo), changes)
    caps = diff_capabilities(old_dep, new_dep)
    return AnalysisReport(
        old_path=str(old_dep),
        new_path=str(new_dep),
        repo_path=str(repo),
        breaking_changes=changes,
        impacted_sites=impacts,
        new_capabilities=caps,
    )


def test_json_reporter_structure(py_sample_project: tuple[Path, Path, Path]) -> None:
    report = _build_report(py_sample_project)
    data = json.loads(render_json(report))

    assert data["tool"]["name"] == "depwatch"
    assert data["summary"]["breaking_changes"] == len(report.breaking_changes)
    assert data["summary"]["impacted_sites"] == len(report.impacted_sites)
    assert data["summary"]["new_capabilities"] == len(report.new_capabilities)
    assert len(data["breaking_changes"]) > 0
    assert len(data["impacted_sites"]) > 0
    assert len(data["new_capabilities"]) == 2


def test_sarif_v210_schema_validity(py_sample_project: tuple[Path, Path, Path]) -> None:
    report = _build_report(py_sample_project)
    sarif = json.loads(render_sarif(report))

    assert sarif["$schema"] == SARIF_SCHEMA
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "depwatch"
    assert isinstance(driver["rules"], list) and len(driver["rules"]) > 0

    rule_ids = {r["id"] for r in driver["rules"]}
    assert isinstance(run["results"], list) and len(run["results"]) > 0
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert res["level"] in {"error", "warning", "note"}
        assert res["message"]["text"]
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"]
        assert loc["region"]["startLine"] >= 1


def test_terminal_reporter_renders_output(py_sample_project: tuple[Path, Path, Path]) -> None:
    report = _build_report(py_sample_project)
    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)
    render_terminal(report, console=console)
    output = buf.getvalue()
    assert "Breaking Changes" in output
    assert "Impacted Consumer Sites" in output
    assert "Newly Introduced Supply-Chain Capabilities" in output


def test_terminal_reporter_escapes_markup_and_strips_control_chars() -> None:
    change = BreakingChange(
        kind="removed_symbol",
        symbol_name="[bold red]evil_sym[/bold red]\x1b[31m\rFAKE",
        symbol_kind="function",
        old_file="mod\x1b[2J.py",
        old_line=1,
        new_file=None,
        new_line=None,
        detail="Detail [red]markup[/red]\r\x1b[32mgreen",
    )
    site = ImpactedSite(
        change=change,
        site_type="call",
        file_path="app\r.py",
        line=5,
        column=1,
        snippet="evil_sym(\x1b[33m'x'\x1b[0m)\r[/]",
        reason="called",
    )
    report = AnalysisReport(
        old_path="old",
        new_path="new",
        repo_path="repo",
        breaking_changes=(change,),
        impacted_sites=(site,),
        new_capabilities=(),
    )
    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=200)
    render_terminal(report, console=console)
    output = buf.getvalue()

    assert "\x1b" not in output
    assert "\r" not in output
    assert "[bold red]evil_sym[/bold red]FAKE" in output
    assert "[red]markup[/red]green" in output
    assert "[/]" in output
