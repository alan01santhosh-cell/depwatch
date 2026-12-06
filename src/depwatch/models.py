"""Immutable domain models for depwatch."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Language = Literal["python", "typescript", "javascript"]
SymbolKind = Literal["function", "class", "method", "constant"]
ParamKind = Literal[
    "positional",
    "positional_only",
    "keyword_only",
    "var_positional",
    "var_keyword",
]
BreakingChangeKind = Literal[
    "removed_symbol",
    "renamed_symbol",
    "removed_parameter",
    "added_required_parameter",
    "reordered_parameter",
    "changed_parameter_name",
    "changed_parameter_type",
]
CapabilityCategory = Literal[
    "process_execution",
    "dynamic_eval",
    "network_access",
    "filesystem_write",
]
Severity = Literal["error", "warning", "note"]


@dataclass(frozen=True)
class Parameter:
    """Represents a function or method parameter."""

    name: str
    type_annotation: str | None = None
    has_default: bool = False
    kind: ParamKind = "positional"
    position: int = 0


@dataclass(frozen=True)
class ExportedSymbol:
    """Represents an exported symbol extracted from a module AST."""

    name: str
    kind: SymbolKind
    file_path: str
    line: int
    language: Language
    parameters: tuple[Parameter, ...] = ()
    return_type: str | None = None
    body_fingerprint: str | None = None


@dataclass(frozen=True)
class ImportSite:
    """Represents an import statement in a source file."""

    module: str
    imported_names: tuple[str, ...]
    aliases: tuple[tuple[str, str], ...]
    file_path: str
    line: int
    language: Language


@dataclass(frozen=True)
class CallSite:
    """Represents a function, method, or constructor call site."""

    callee_name: str
    base_name: str | None
    file_path: str
    line: int
    column: int
    arg_count: int
    keyword_args: tuple[str, ...]
    language: Language
    snippet: str


@dataclass(frozen=True)
class ModuleAnalysis:
    """Aggregated static analysis result for a directory or file."""

    root_path: str
    symbols: tuple[ExportedSymbol, ...]
    imports: tuple[ImportSite, ...]
    calls: tuple[CallSite, ...]


@dataclass(frozen=True)
class BreakingChange:
    """Represents a detected API breaking change between two versions."""

    kind: BreakingChangeKind
    symbol_name: str
    symbol_kind: SymbolKind
    old_file: str
    old_line: int
    new_file: str | None
    new_line: int | None
    detail: str
    new_symbol_name: str | None = None
    severity: Severity = "error"


@dataclass(frozen=True)
class CapabilityFinding:
    """Represents a high-risk supply-chain capability detected in an AST."""

    category: CapabilityCategory
    api_name: str
    file_path: str
    line: int
    column: int
    snippet: str
    severity: Severity = "warning"


@dataclass(frozen=True)
class ImpactedSite:
    """Represents a consumer repository location impacted by a breaking change."""

    change: BreakingChange
    site_type: Literal["call", "import"]
    file_path: str
    line: int
    column: int
    snippet: str
    reason: str


@dataclass(frozen=True)
class AnalysisReport:
    """Complete diff, impact, and supply-chain analysis report."""

    old_path: str
    new_path: str
    repo_path: str | None
    breaking_changes: tuple[BreakingChange, ...]
    impacted_sites: tuple[ImpactedSite, ...]
    new_capabilities: tuple[CapabilityFinding, ...]
