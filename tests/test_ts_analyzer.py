"""Tests for TypeScript/JavaScript AST analyzer."""

from __future__ import annotations

from pathlib import Path

import pytest

from depwatch.ts_analyzer import analyze_ts_path


def test_analyze_ts_exports_and_params(ts_sample_project: tuple[Path, Path, Path]) -> None:
    old_dep, _, _ = ts_sample_project
    analysis = analyze_ts_path(old_dep)

    by_name = {s.name: s for s in analysis.symbols}
    assert "formatToken" in by_name
    assert "oldCompute" in by_name
    assert "ApiClient" in by_name
    assert "ApiClient.getUser" in by_name

    fmt = by_name["formatToken"]
    assert [p.name for p in fmt.parameters] == ["token", "prefix"]
    assert fmt.parameters[0].has_default is False
    assert fmt.parameters[1].has_default is True


def test_analyze_js_arrow_and_commonjs_imports(tmp_path: Path) -> None:
    js_file = tmp_path / "app.js"
    js_file.write_text(
        "const { helper } = require('my-pkg');\n"
        "export const compute = (a, b = 1) => a + b;\n"
        "const res = helper(10);\n",
        encoding="utf-8",
    )
    analysis = analyze_ts_path(js_file)
    by_name = {s.name: s for s in analysis.symbols}
    assert "compute" in by_name
    assert by_name["compute"].kind == "function"
    assert [p.name for p in by_name["compute"].parameters] == ["a", "b"]
    assert by_name["compute"].parameters[1].has_default is True
    assert any(
        imp.module == "my-pkg" and "helper" in imp.imported_names for imp in analysis.imports
    )
    assert any(c.callee_name == "helper" and c.arg_count == 1 for c in analysis.calls)


def test_analyze_ts_rejects_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.ts"
    secret.write_text("export function leakedSecret(): string { return 'x'; }\n", encoding="utf-8")

    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "safe.ts").write_text(
        "export function safeFn(): string { return 'ok'; }\n", encoding="utf-8"
    )
    evil_link = pkg / "evil.ts"
    try:
        evil_link.symlink_to(secret)
    except OSError:
        pytest.skip("symlinks not supported in this environment")

    analysis = analyze_ts_path(pkg)
    names = {s.name for s in analysis.symbols}
    assert "safeFn" in names
    assert "leakedSecret" not in names


def test_analyze_ts_skips_symlink_and_outside_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    safe_file = pkg / "safe.ts"
    symlinked_file = pkg / "evil_sym.ts"
    outside_file = pkg / "evil_outside.ts"
    safe_file.write_text("export function safeFn(): string { return 'ok'; }\n", encoding="utf-8")
    symlinked_file.write_text(
        "export function symFn(): string { return 'bad'; }\n", encoding="utf-8"
    )
    outside_file.write_text(
        "export function outsideFn(): string { return 'bad'; }\n", encoding="utf-8"
    )

    orig_is_symlink = Path.is_symlink
    orig_resolve = Path.resolve

    def fake_is_symlink(self: Path) -> bool:
        if self.name == "evil_sym.ts":
            return True
        return orig_is_symlink(self)

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "evil_outside.ts":
            return tmp_path / "outside_target.ts"
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    monkeypatch.setattr(Path, "resolve", fake_resolve)

    analysis = analyze_ts_path(pkg)
    names = {s.name for s in analysis.symbols}
    assert names == {"safeFn"}
