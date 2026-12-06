"""AST-level breaking-change diff engine."""

from __future__ import annotations

from pathlib import Path

from depwatch.models import (
    BreakingChange,
    ExportedSymbol,
    ModuleAnalysis,
    Parameter,
)
from depwatch.py_analyzer import analyze_python_path
from depwatch.ts_analyzer import analyze_ts_path


def analyze_path(root: Path) -> ModuleAnalysis:
    """Analyze both Python and TypeScript/JavaScript files under root."""
    py = analyze_python_path(root)
    ts = analyze_ts_path(root)
    return ModuleAnalysis(
        root_path=str(root.resolve()),
        symbols=py.symbols + ts.symbols,
        imports=py.imports + ts.imports,
        calls=py.calls + ts.calls,
    )


def _index_symbols(
    symbols: tuple[ExportedSymbol, ...],
) -> dict[tuple[str, str], list[ExportedSymbol]]:
    """Group symbols by (name, kind)."""
    index: dict[tuple[str, str], list[ExportedSymbol]] = {}
    for sym in symbols:
        index.setdefault((sym.name, sym.kind), []).append(sym)
    return index


def _param_signature(params: tuple[Parameter, ...]) -> tuple[tuple[str, str | None], ...]:
    """Return parameter (name, type_annotation) tuple for rename matching."""
    return tuple((p.name, p.type_annotation) for p in params)


def _find_rename_matches(
    removed: list[ExportedSymbol],
    added: list[ExportedSymbol],
) -> tuple[list[tuple[ExportedSymbol, ExportedSymbol]], list[ExportedSymbol]]:
    """Match removed symbols to added symbols that appear to be renames."""
    matched_pairs: list[tuple[ExportedSymbol, ExportedSymbol]] = []
    used_added: set[int] = set()
    still_removed: list[ExportedSymbol] = []

    for old_sym in removed:
        best_idx: int | None = None

        # 1. Exact body fingerprint match in same file & kind
        if old_sym.body_fingerprint is not None:
            for idx, new_sym in enumerate(added):
                if idx in used_added:
                    continue
                if (
                    new_sym.kind == old_sym.kind
                    and new_sym.language == old_sym.language
                    and new_sym.file_path == old_sym.file_path
                    and new_sym.body_fingerprint == old_sym.body_fingerprint
                ):
                    best_idx = idx
                    break

        # 2. Matching non-empty parameter signature in same file & kind
        if best_idx is None and old_sym.parameters:
            old_sig = _param_signature(old_sym.parameters)
            for idx, new_sym in enumerate(added):
                if idx in used_added:
                    continue
                if (
                    new_sym.kind == old_sym.kind
                    and new_sym.language == old_sym.language
                    and new_sym.file_path == old_sym.file_path
                    and _param_signature(new_sym.parameters) == old_sig
                ):
                    best_idx = idx
                    break

        if best_idx is not None:
            used_added.add(best_idx)
            matched_pairs.append((old_sym, added[best_idx]))
        else:
            still_removed.append(old_sym)

    return matched_pairs, still_removed


def _diff_parameters(old_sym: ExportedSymbol, new_sym: ExportedSymbol) -> list[BreakingChange]:
    """Compare parameters between matched old and new symbols."""
    changes: list[BreakingChange] = []
    old_params = [p for p in old_sym.parameters if p.kind not in ("var_positional", "var_keyword")]
    new_params = [p for p in new_sym.parameters if p.kind not in ("var_positional", "var_keyword")]

    old_by_name = {p.name: p for p in old_params}
    new_by_name = {p.name: p for p in new_params}
    old_by_pos = {p.position: p for p in old_params}
    new_by_pos = {p.position: p for p in new_params}

    paired_renames: dict[str, str] = {}

    for old_p in old_params:
        if old_p.name in new_by_name:
            continue
        new_at_pos = new_by_pos.get(old_p.position)
        if (
            new_at_pos is not None
            and new_at_pos.name not in old_by_name
            and len(old_params) == len(new_params)
            and old_p.has_default == new_at_pos.has_default
        ):
            paired_renames[old_p.name] = new_at_pos.name
            changes.append(
                BreakingChange(
                    kind="changed_parameter_name",
                    symbol_name=old_sym.name,
                    symbol_kind=old_sym.kind,
                    old_file=old_sym.file_path,
                    old_line=old_sym.line,
                    new_file=new_sym.file_path,
                    new_line=new_sym.line,
                    detail=(
                        f"Parameter '{old_p.name}' renamed to '{new_at_pos.name}' "
                        f"at position {old_p.position}"
                    ),
                    severity="warning",
                )
            )
        else:
            changes.append(
                BreakingChange(
                    kind="removed_parameter",
                    symbol_name=old_sym.name,
                    symbol_kind=old_sym.kind,
                    old_file=old_sym.file_path,
                    old_line=old_sym.line,
                    new_file=new_sym.file_path,
                    new_line=new_sym.line,
                    detail=f"Parameter '{old_p.name}' was removed from '{old_sym.name}'",
                    severity="error",
                )
            )

    renamed_targets = set(paired_renames.values())
    for new_p in new_params:
        if new_p.name in old_by_name or new_p.name in renamed_targets:
            continue
        if not new_p.has_default:
            changes.append(
                BreakingChange(
                    kind="added_required_parameter",
                    symbol_name=old_sym.name,
                    symbol_kind=old_sym.kind,
                    old_file=old_sym.file_path,
                    old_line=old_sym.line,
                    new_file=new_sym.file_path,
                    new_line=new_sym.line,
                    detail=(
                        f"Added required parameter '{new_p.name}' (no default) "
                        f"to '{old_sym.name}'"
                    ),
                    severity="error",
                )
            )

    # Check relative order of common positional parameters
    common_old_order = [
        p.name
        for p in old_params
        if p.name in new_by_name and p.kind in ("positional", "positional_only")
    ]
    common_new_order = [
        p.name
        for p in new_params
        if p.name in old_by_name and p.kind in ("positional", "positional_only")
    ]
    if common_old_order != common_new_order and set(common_old_order) == set(common_new_order):
        changes.append(
            BreakingChange(
                kind="reordered_parameter",
                symbol_name=old_sym.name,
                symbol_kind=old_sym.kind,
                old_file=old_sym.file_path,
                old_line=old_sym.line,
                new_file=new_sym.file_path,
                new_line=new_sym.line,
                detail=(
                    f"Positional parameters reordered in '{old_sym.name}': "
                    f"{common_old_order} -> {common_new_order}"
                ),
                severity="error",
            )
        )

    # Check parameter type annotation changes
    for old_p in old_params:
        target_name = paired_renames.get(old_p.name, old_p.name)
        new_p = new_by_name.get(target_name) or new_by_pos.get(old_p.position)
        if new_p is None or new_p.name != target_name:
            continue
        if old_p.type_annotation and new_p.type_annotation:
            old_t = old_p.type_annotation.replace(" ", "")
            new_t = new_p.type_annotation.replace(" ", "")
            if old_t != new_t:
                changes.append(
                    BreakingChange(
                        kind="changed_parameter_type",
                        symbol_name=old_sym.name,
                        symbol_kind=old_sym.kind,
                        old_file=old_sym.file_path,
                        old_line=old_sym.line,
                        new_file=new_sym.file_path,
                        new_line=new_sym.line,
                        detail=(
                            f"Parameter '{old_p.name}' type changed from "
                            f"'{old_p.type_annotation}' to '{new_p.type_annotation}'"
                        ),
                        severity="warning",
                    )
                )

    _ = old_by_pos  # kept for clarity
    return changes


def diff_analyses(
    old_analysis: ModuleAnalysis,
    new_analysis: ModuleAnalysis,
) -> tuple[BreakingChange, ...]:
    """Compare old and new ModuleAnalysis objects and return all breaking changes."""
    old_index = _index_symbols(old_analysis.symbols)
    new_index = _index_symbols(new_analysis.symbols)

    matched_pairs: list[tuple[ExportedSymbol, ExportedSymbol]] = []
    unmatched_old: list[ExportedSymbol] = []
    unmatched_new: list[ExportedSymbol] = []

    all_keys = set(old_index.keys()) | set(new_index.keys())
    for key in sorted(all_keys):
        old_list = old_index.get(key, [])
        new_list = new_index.get(key, [])
        if old_list and new_list:
            new_by_file = {s.file_path: s for s in new_list}
            for old_sym in old_list:
                if old_sym.file_path in new_by_file:
                    matched_pairs.append((old_sym, new_by_file.pop(old_sym.file_path)))
                elif new_by_file:
                    _, fallback = new_by_file.popitem()
                    matched_pairs.append((old_sym, fallback))
                else:
                    unmatched_old.append(old_sym)
            unmatched_new.extend(new_by_file.values())
        else:
            unmatched_old.extend(old_list)
            unmatched_new.extend(new_list)

    renamed_pairs, truly_removed = _find_rename_matches(unmatched_old, unmatched_new)

    changes: list[BreakingChange] = []

    for old_sym in truly_removed:
        changes.append(
            BreakingChange(
                kind="removed_symbol",
                symbol_name=old_sym.name,
                symbol_kind=old_sym.kind,
                old_file=old_sym.file_path,
                old_line=old_sym.line,
                new_file=None,
                new_line=None,
                detail=f"Exported {old_sym.kind} '{old_sym.name}' was removed",
                severity="error",
            )
        )

    for old_sym, new_sym in renamed_pairs:
        changes.append(
            BreakingChange(
                kind="renamed_symbol",
                symbol_name=old_sym.name,
                symbol_kind=old_sym.kind,
                old_file=old_sym.file_path,
                old_line=old_sym.line,
                new_file=new_sym.file_path,
                new_line=new_sym.line,
                new_symbol_name=new_sym.name,
                detail=(
                    f"Exported {old_sym.kind} '{old_sym.name}' appears renamed to "
                    f"'{new_sym.name}'"
                ),
                severity="error",
            )
        )
        if old_sym.kind in ("function", "method", "class"):
            changes.extend(_diff_parameters(old_sym, new_sym))

    for old_sym, new_sym in matched_pairs:
        if old_sym.kind in ("function", "method", "class"):
            changes.extend(_diff_parameters(old_sym, new_sym))

    return tuple(changes)
