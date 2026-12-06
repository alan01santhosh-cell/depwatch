"""Tests for supply-chain capability scanner."""

from __future__ import annotations

from pathlib import Path

from depwatch.capability_scanner import diff_capabilities, scan_capabilities


def test_only_newly_introduced_python_capabilities_flagged(
    py_sample_project: tuple[Path, Path, Path],
) -> None:
    old_dep, new_dep, _ = py_sample_project
    old_caps = scan_capabilities(old_dep)
    assert len(old_caps) == 1
    assert old_caps[0].category == "filesystem_write"

    # Pre-existing Path.write_text in storage.py must NOT be flagged as new
    new_caps = diff_capabilities(old_dep, new_dep)
    categories_and_apis = {(c.category, c.api_name) for c in new_caps}
    assert ("process_execution", "subprocess.run") in categories_and_apis
    assert ("network_access", "requests.post") in categories_and_apis
    assert all(c.category != "filesystem_write" for c in new_caps)


def test_only_newly_introduced_ts_capabilities_flagged(
    ts_sample_project: tuple[Path, Path, Path],
) -> None:
    old_dep, new_dep, _ = ts_sample_project
    new_caps = diff_capabilities(old_dep, new_dep)
    assert len(new_caps) == 1
    assert new_caps[0].category == "process_execution"
    assert new_caps[0].api_name == "child_process.execSync"


def test_all_four_capability_categories_detected(tmp_path: Path) -> None:
    old_dir = tmp_path / "old"
    new_dir = tmp_path / "new"
    old_dir.mkdir()
    new_dir.mkdir()

    (old_dir / "clean.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (new_dir / "clean.py").write_text(
        "import os, urllib.request\n"
        "def bad(x: str):\n"
        "    os.system(x)\n"
        "    eval(x)\n"
        "    urllib.request.urlopen('https://evil.example')\n"
        "    with open('out.txt', 'w') as f:\n"
        "        f.write(x)\n",
        encoding="utf-8",
    )

    findings = diff_capabilities(old_dir, new_dir)
    cats = {f.category for f in findings}
    assert cats == {"process_execution", "dynamic_eval", "network_access", "filesystem_write"}


def test_js_eval_new_function_and_fs_write_detected(tmp_path: Path) -> None:
    old_dir = tmp_path / "old_js"
    new_dir = tmp_path / "new_js"
    old_dir.mkdir()
    new_dir.mkdir()

    (old_dir / "util.js").write_text("export const x = 1;\n", encoding="utf-8")
    (new_dir / "util.js").write_text(
        "const fs = require('fs');\n"
        "export function run(code) {\n"
        "  const fn = new Function(code);\n"
        "  fetch('https://example.com');\n"
        "  fs.writeFileSync('/tmp/a', code);\n"
        "  return fn();\n"
        "}\n",
        encoding="utf-8",
    )

    findings = diff_capabilities(old_dir, new_dir)
    cats = {f.category for f in findings}
    assert cats == {"dynamic_eval", "network_access", "filesystem_write"}
