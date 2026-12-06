"""Consumer repository impact tracer for breaking changes."""

from __future__ import annotations

from collections import defaultdict

from depwatch.models import (
    BreakingChange,
    CallSite,
    ImpactedSite,
    ImportSite,
    ModuleAnalysis,
)


def _build_file_symbol_map(
    imports: tuple[ImportSite, ...],
) -> dict[str, dict[str, tuple[str, str]]]:
    """Map file_path -> {local_name: (module, original_name)}."""
    mapping: dict[str, dict[str, tuple[str, str]]] = defaultdict(dict)
    for imp in imports:
        for orig_name, local_name in imp.aliases:
            mapping[imp.file_path][local_name] = (imp.module, orig_name)
    return mapping


def _resolve_call_symbol(
    call: CallSite,
    file_imports: dict[str, tuple[str, str]],
) -> str | None:
    """Resolve a CallSite's callee_name to an exported symbol name if imported."""
    callee = call.callee_name
    parts = callee.split(".")

    # Direct call to an imported symbol: e.g. `parse_data(...)` or `new Client(...)`
    if parts[0] in file_imports:
        mod, orig = file_imports[parts[0]]
        if len(parts) >= 2 and (orig == "*" or orig == mod):
            # Namespace import: e.g. `import mylib` -> `mylib.parse_data`
            return ".".join(parts[1:])
        if len(parts) == 1:
            return orig
        return f"{orig}.{'.'.join(parts[1:])}"

    return None


def _matches_change_symbol(resolved_name: str, change: BreakingChange) -> bool:
    """Return True if resolved_name matches the breaking change's symbol."""
    if resolved_name == change.symbol_name:
        return True
    # Class constructor breaking changes also affect `ClassName(...)` calls
    if change.symbol_kind == "method" and change.symbol_name.endswith(
        (".__init__", ".constructor")
    ):
        cls_name = change.symbol_name.rsplit(".", 1)[0]
        if resolved_name == cls_name:
            return True
    return False


def _trace_import_impacts(
    imports: tuple[ImportSite, ...],
    changes_by_symbol: dict[str, list[BreakingChange]],
) -> list[ImpactedSite]:
    """Find import statements in the consumer repo that import removed/renamed symbols."""
    impacted: list[ImpactedSite] = []
    for imp in imports:
        for orig_name, local_name in imp.aliases:
            if orig_name in ("*", "default"):
                continue
            for change in changes_by_symbol.get(orig_name, []):
                if change.kind in ("removed_symbol", "renamed_symbol"):
                    alias_note = f" (aliased as '{local_name}')" if local_name != orig_name else ""
                    impacted.append(
                        ImpactedSite(
                            change=change,
                            site_type="import",
                            file_path=imp.file_path,
                            line=imp.line,
                            column=1,
                            snippet=f"import {orig_name}{alias_note} from {imp.module}",
                            reason=change.detail,
                        )
                    )
    return impacted


def _trace_call_impacts(
    calls: tuple[CallSite, ...],
    file_imports_map: dict[str, dict[str, tuple[str, str]]],
    changes: tuple[BreakingChange, ...],
) -> list[ImpactedSite]:
    """Find call sites in the consumer repo impacted by breaking changes."""
    impacted: list[ImpactedSite] = []
    for call in calls:
        file_imports = file_imports_map.get(call.file_path, {})
        resolved = _resolve_call_symbol(call, file_imports)
        candidates = [resolved] if resolved else []
        # Also allow matching method calls like `client.fetch(...)` against `Client.fetch`
        if not resolved and "." in call.callee_name:
            method_part = call.callee_name.split(".", 1)[1]
            candidates.append(f"*.{method_part}")

        for change in changes:
            matched = False
            for cand in candidates:
                if cand.startswith("*."):
                    suffix = cand[1:]  # `.method`
                    if change.symbol_kind == "method" and change.symbol_name.endswith(suffix):
                        matched = True
                        break
                elif _matches_change_symbol(cand, change):
                    matched = True
                    break

            if not matched:
                continue

            impacted.append(
                ImpactedSite(
                    change=change,
                    site_type="call",
                    file_path=call.file_path,
                    line=call.line,
                    column=call.column,
                    snippet=call.snippet,
                    reason=f"Calls '{change.symbol_name}': {change.detail}",
                )
            )
    return impacted


def trace_impact(
    repo_analysis: ModuleAnalysis,
    changes: tuple[BreakingChange, ...],
) -> tuple[ImpactedSite, ...]:
    """Trace all import and call sites in repo_analysis impacted by breaking changes."""
    if not changes:
        return ()

    changes_by_symbol: dict[str, list[BreakingChange]] = defaultdict(list)
    for change in changes:
        changes_by_symbol[change.symbol_name].append(change)

    file_imports_map = _build_file_symbol_map(repo_analysis.imports)
    impacts: list[ImpactedSite] = []
    impacts.extend(_trace_import_impacts(repo_analysis.imports, changes_by_symbol))
    impacts.extend(_trace_call_impacts(repo_analysis.calls, file_imports_map, changes))

    # Deduplicate and sort deterministically by file_path, line, column, kind, detail
    seen: set[tuple[str, int, int, str, str, str, str]] = set()
    unique: list[ImpactedSite] = []
    for item in sorted(
        impacts,
        key=lambda x: (
            x.file_path,
            x.line,
            x.column,
            x.site_type,
            x.change.symbol_name,
            x.change.kind,
            x.change.detail,
        ),
    ):
        key = (
            item.file_path,
            item.line,
            item.column,
            item.site_type,
            item.change.symbol_name,
            item.change.kind,
            item.change.detail,
        )
        if key not in seen:
            seen.add(key)
            unique.append(item)

    return tuple(unique)
