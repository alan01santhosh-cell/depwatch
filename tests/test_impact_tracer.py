"""Tests for consumer repository impact tracing."""

from __future__ import annotations

from pathlib import Path

from depwatch.diff_engine import analyze_path, diff_analyses
from depwatch.impact_tracer import trace_impact


def test_python_exact_file_line_impact_tracing(
    py_sample_project: tuple[Path, Path, Path],
) -> None:
    old_dep, new_dep, repo = py_sample_project
    changes = diff_analyses(analyze_path(old_dep), analyze_path(new_dep))
    impacts = trace_impact(analyze_path(repo), changes)

    locations = {(i.file_path, i.line, i.site_type, i.change.symbol_name) for i in impacts}
    # app/service.py line 1: imports legacy_helper & MAX_RETRIES
    assert ("app/service.py", 1, "import", "MAX_RETRIES") in locations
    assert ("app/service.py", 1, "import", "legacy_helper") in locations
    # app/service.py line 4: DataClient(...)
    assert ("app/service.py", 4, "call", "DataClient") in locations
    # app/service.py line 5: legacy_helper(...)
    assert ("app/service.py", 5, "call", "legacy_helper") in locations
    # app/service.py line 6: parse_payload(...)
    assert ("app/service.py", 6, "call", "parse_payload") in locations
    # app/worker.py line 4: mylib.legacy_helper(...)
    assert ("app/worker.py", 4, "call", "legacy_helper") in locations


def test_ts_exact_file_line_impact_tracing(
    ts_sample_project: tuple[Path, Path, Path],
) -> None:
    old_dep, new_dep, repo = ts_sample_project
    changes = diff_analyses(analyze_path(old_dep), analyze_path(new_dep))
    impacts = trace_impact(analyze_path(repo), changes)

    locations = {(i.file_path, i.line, i.site_type, i.change.symbol_name) for i in impacts}
    assert ("src/index.ts", 1, "import", "oldCompute") in locations
    assert ("src/index.ts", 3, "call", "ApiClient") in locations
    assert ("src/index.ts", 4, "call", "formatToken") in locations
    assert ("src/index.ts", 5, "call", "oldCompute") in locations


def test_multiple_breaking_changes_on_same_call_site(tmp_path: Path) -> None:
    old_dir = tmp_path / "old"
    new_dir = tmp_path / "new"
    repo_dir = tmp_path / "repo"
    for d in (old_dir, new_dir, repo_dir):
        d.mkdir()

    (old_dir / "lib.py").write_text(
        "def process(item: str, mode: int) -> None:\n    pass\n", encoding="utf-8"
    )
    (new_dir / "lib.py").write_text(
        "def process(item: bytes, flag: bool) -> None:\n    pass\n", encoding="utf-8"
    )
    (repo_dir / "consumer.py").write_text(
        "from lib import process\n\nprocess('a', 1)\n", encoding="utf-8"
    )

    changes = diff_analyses(analyze_path(old_dir), analyze_path(new_dir))
    impacts = trace_impact(analyze_path(repo_dir), changes)

    call_impacts = [i for i in impacts if i.site_type == "call" and i.line == 3]
    kinds = {i.change.kind for i in call_impacts}
    assert "changed_parameter_type" in kinds
    assert "changed_parameter_name" in kinds
    assert len(call_impacts) >= 2
