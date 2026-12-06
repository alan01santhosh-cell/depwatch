"""Tests for the depwatch Typer CLI."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from depwatch.cli import app

runner = CliRunner()


def test_cli_diff_fail_on_breaking_returns_exit_1(
    py_sample_project: tuple[Path, Path, Path],
) -> None:
    old_dep, new_dep, repo = py_sample_project
    result = runner.invoke(
        app,
        [
            "diff",
            str(old_dep),
            str(new_dep),
            "--repo",
            str(repo),
            "--format",
            "json",
            "--fail-on-breaking",
        ],
    )
    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["summary"]["breaking_changes"] > 0


def test_cli_diff_clean_returns_exit_0(tmp_path: Path) -> None:
    v1 = tmp_path / "v1"
    v2 = tmp_path / "v2"
    v1.mkdir()
    v2.mkdir()
    (v1 / "lib.py").write_text("def greet(name: str) -> str:\n    return name\n", encoding="utf-8")
    (v2 / "lib.py").write_text(
        "def greet(name: str, excited: bool = False) -> str:\n    return name\n",
        encoding="utf-8",
    )

    out_file = tmp_path / "report.sarif"
    result = runner.invoke(
        app,
        [
            "diff",
            str(v1),
            str(v2),
            "--format",
            "sarif",
            "--out",
            str(out_file),
            "--fail-on-breaking",
            "--fail-on-capability",
        ],
    )
    assert result.exit_code == 0
    assert out_file.exists()
    sarif = json.loads(out_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []


def test_cli_fail_on_capability_returns_exit_1(
    py_sample_project: tuple[Path, Path, Path],
) -> None:
    old_dep, new_dep, _ = py_sample_project
    result = runner.invoke(
        app,
        ["diff", str(old_dep), str(new_dep), "--fail-on-capability"],
    )
    assert result.exit_code == 1


def test_cli_scan_subcommand(py_sample_project: tuple[Path, Path, Path]) -> None:
    _, new_dep, _ = py_sample_project
    result = runner.invoke(
        app,
        ["scan", str(new_dep), "--format", "json", "--fail-on-capability"],
    )
    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["summary"]["new_capabilities"] >= 2


def test_cli_terminal_out_creates_parent_directories(
    py_sample_project: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    old_dep, new_dep, _ = py_sample_project
    out_file = tmp_path / "nested" / "reports" / "out.txt"
    result = runner.invoke(
        app,
        ["diff", str(old_dep), str(new_dep), "--format", "terminal", "--out", str(out_file)],
    )
    assert result.exit_code == 0
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "depwatch" in content
    assert "Breaking Changes" in content
