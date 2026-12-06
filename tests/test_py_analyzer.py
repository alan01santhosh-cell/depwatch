"""Tests for Python AST analyzer."""

from __future__ import annotations

from pathlib import Path

import pytest

from depwatch.py_analyzer import analyze_python_path


def test_analyze_python_exports_and_params(py_sample_project: tuple[Path, Path, Path]) -> None:
    old_dep, _, _ = py_sample_project
    analysis = analyze_python_path(old_dep)

    by_name = {s.name: s for s in analysis.symbols}
    assert "parse_payload" in by_name
    assert "legacy_helper" in by_name
    assert "DataClient" in by_name
    assert "DataClient.fetch_item" in by_name
    assert "MAX_RETRIES" in by_name

    parse_sym = by_name["parse_payload"]
    assert parse_sym.kind == "function"
    assert [p.name for p in parse_sym.parameters] == ["raw", "strict"]
    assert parse_sym.parameters[0].has_default is False
    assert parse_sym.parameters[1].has_default is True
    assert parse_sym.parameters[0].type_annotation == "str"


def test_analyze_python_respects_dunder_all(tmp_path: Path) -> None:
    mod = tmp_path / "pkg.py"
    mod.write_text(
        '__all__ = ["public_fn"]\n\n'
        "def public_fn(x: int) -> int:\n"
        "    return x\n\n"
        "def hidden_fn(y: int) -> int:\n"
        "    return y\n",
        encoding="utf-8",
    )
    analysis = analyze_python_path(mod)
    names = {s.name for s in analysis.symbols}
    assert names == {"public_fn"}


def test_analyze_python_imports_and_calls(py_sample_project: tuple[Path, Path, Path]) -> None:
    _, _, repo = py_sample_project
    analysis = analyze_python_path(repo)

    assert len(analysis.imports) == 2
    callees = {c.callee_name for c in analysis.calls}
    assert {"DataClient", "legacy_helper", "parse_payload", "mylib.legacy_helper"}.issubset(callees)


def test_analyze_python_rejects_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.py"
    secret.write_text("def leaked_secret() -> str:\n    return 'x'\n", encoding="utf-8")

    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "safe.py").write_text("def safe_fn() -> str:\n    return 'ok'\n", encoding="utf-8")
    evil_link = pkg / "evil.py"
    try:
        evil_link.symlink_to(secret)
    except OSError:
        pytest.skip("symlinks not supported in this environment")

    analysis = analyze_python_path(pkg)
    names = {s.name for s in analysis.symbols}
    assert "safe_fn" in names
    assert "leaked_secret" not in names


def test_analyze_python_skips_symlink_and_outside_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    safe_file = pkg / "safe.py"
    symlinked_file = pkg / "evil_sym.py"
    outside_file = pkg / "evil_outside.py"
    safe_file.write_text("def safe_fn() -> str:\n    return 'ok'\n", encoding="utf-8")
    symlinked_file.write_text("def sym_fn() -> str:\n    return 'bad'\n", encoding="utf-8")
    outside_file.write_text("def outside_fn() -> str:\n    return 'bad'\n", encoding="utf-8")

    orig_is_symlink = Path.is_symlink
    orig_resolve = Path.resolve

    def fake_is_symlink(self: Path) -> bool:
        if self.name == "evil_sym.py":
            return True
        return orig_is_symlink(self)

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "evil_outside.py":
            return tmp_path / "outside_target.py"
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    monkeypatch.setattr(Path, "resolve", fake_resolve)

    analysis = analyze_python_path(pkg)
    names = {s.name for s in analysis.symbols}
    assert names == {"safe_fn"}
