"""Tests for AST-level breaking-change diff engine."""

from __future__ import annotations

from pathlib import Path

from depwatch.diff_engine import analyze_path, diff_analyses


def test_python_breaking_changes(py_sample_project: tuple[Path, Path, Path]) -> None:
    old_dep, new_dep, _ = py_sample_project
    changes = diff_analyses(analyze_path(old_dep), analyze_path(new_dep))

    kinds_by_symbol = {(c.symbol_name, c.kind) for c in changes}
    assert ("MAX_RETRIES", "removed_symbol") in kinds_by_symbol
    assert ("legacy_helper", "renamed_symbol") in kinds_by_symbol
    assert ("parse_payload", "removed_parameter") in kinds_by_symbol
    assert ("parse_payload", "added_required_parameter") in kinds_by_symbol
    assert ("DataClient", "added_required_parameter") in kinds_by_symbol

    rename_change = next(c for c in changes if c.kind == "renamed_symbol")
    assert rename_change.new_symbol_name == "modern_helper"


def test_ts_breaking_changes(ts_sample_project: tuple[Path, Path, Path]) -> None:
    old_dep, new_dep, _ = ts_sample_project
    changes = diff_analyses(analyze_path(old_dep), analyze_path(new_dep))

    kinds_by_symbol = {(c.symbol_name, c.kind) for c in changes}
    assert ("oldCompute", "renamed_symbol") in kinds_by_symbol
    assert ("formatToken", "removed_parameter") in kinds_by_symbol
    assert ("formatToken", "added_required_parameter") in kinds_by_symbol
    assert ("ApiClient", "added_required_parameter") in kinds_by_symbol


def test_reordered_positional_parameters(tmp_path: Path) -> None:
    old_dir = tmp_path / "old"
    new_dir = tmp_path / "new"
    old_dir.mkdir()
    new_dir.mkdir()

    (old_dir / "mod.py").write_text("def connect(host: str, port: int) -> None:\n    pass\n")
    (new_dir / "mod.py").write_text("def connect(port: int, host: str) -> None:\n    pass\n")

    changes = diff_analyses(analyze_path(old_dir), analyze_path(new_dir))
    assert any(c.kind == "reordered_parameter" and c.symbol_name == "connect" for c in changes)


def test_parameter_rename_and_type_change_detection(tmp_path: Path) -> None:
    old_dir = tmp_path / "old"
    new_dir = tmp_path / "new"
    old_dir.mkdir()
    new_dir.mkdir()

    (old_dir / "api.py").write_text(
        "def send(timeout: int, payload: str) -> None:\n    pass\n", encoding="utf-8"
    )
    (new_dir / "api.py").write_text(
        "def send(timeout_ms: int, payload: bytes) -> None:\n    pass\n", encoding="utf-8"
    )

    changes = diff_analyses(analyze_path(old_dir), analyze_path(new_dir))
    by_kind = {c.kind: c for c in changes}
    assert "changed_parameter_name" in by_kind
    assert "timeout" in by_kind["changed_parameter_name"].detail
    assert "timeout_ms" in by_kind["changed_parameter_name"].detail

    assert "changed_parameter_type" in by_kind
    assert "str" in by_kind["changed_parameter_type"].detail
    assert "bytes" in by_kind["changed_parameter_type"].detail
