"""Python AST analyzer using stdlib ast."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from depwatch.models import (
    CallSite,
    ExportedSymbol,
    ImportSite,
    ModuleAnalysis,
    Parameter,
)

IGNORED_DIRS = frozenset(
    {
        "__pycache__",
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "dist",
        "build",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)


def _iter_python_files(root: Path) -> list[Path]:
    """Return sorted list of .py files under root (or [root] if root is a .py file)."""
    resolved_root = root.resolve()
    if root.is_symlink():
        return []
    if root.is_file():
        return [root] if root.suffix == ".py" else []
    files: list[Path] = []
    for path in sorted(root.rglob("*.py")):
        if path.is_symlink():
            continue
        if not path.resolve().is_relative_to(resolved_root):
            continue
        if any(part in IGNORED_DIRS for part in path.relative_to(root).parts):
            continue
        files.append(path)
    return files


def _rel_path(file_path: Path, root: Path) -> str:
    """Return POSIX relative path for a file."""
    if root.is_file():
        return file_path.name
    return file_path.relative_to(root).as_posix()


def _extract_dotted_name(node: ast.AST) -> str | None:
    """Extract dotted name from Name or Attribute AST nodes."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _extract_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return _extract_dotted_name(node.func)
    return None


def _unparse_annotation(node: ast.AST | None) -> str | None:
    """Safely unparse a type annotation AST node."""
    if node is None:
        return None
    try:
        return ast.unparse(node)
    except Exception:
        return None


def _compute_body_fingerprint(body: list[ast.stmt]) -> str | None:
    """Compute a normalized SHA-256 fingerprint of a function body, ignoring docstrings."""
    if not body:
        return None
    stmts = body
    if (
        isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]
    if not stmts:
        return None
    dumped = "|".join(ast.dump(stmt, include_attributes=False) for stmt in stmts)
    return hashlib.sha256(dumped.encode("utf-8")).hexdigest()[:16]


def _extract_parameters(args: ast.arguments, skip_first: bool = False) -> tuple[Parameter, ...]:
    """Extract Parameter objects from an ast.arguments node."""
    params: list[Parameter] = []
    positional = list(args.posonlyargs) + list(args.args)
    num_posonly = len(args.posonlyargs)
    num_pos = len(positional)
    num_defaults = len(args.defaults)
    first_default_idx = num_pos - num_defaults

    pos_index = 0
    for idx, arg in enumerate(positional):
        if skip_first and idx == 0 and arg.arg in ("self", "cls"):
            continue
        kind = "positional_only" if idx < num_posonly else "positional"
        params.append(
            Parameter(
                name=arg.arg,
                type_annotation=_unparse_annotation(arg.annotation),
                has_default=idx >= first_default_idx,
                kind=kind,
                position=pos_index,
            )
        )
        pos_index += 1

    if args.vararg is not None:
        params.append(
            Parameter(
                name=args.vararg.arg,
                type_annotation=_unparse_annotation(args.vararg.annotation),
                has_default=True,
                kind="var_positional",
                position=pos_index,
            )
        )
        pos_index += 1

    for idx, arg in enumerate(args.kwonlyargs):
        kw_default = args.kw_defaults[idx] if idx < len(args.kw_defaults) else None
        params.append(
            Parameter(
                name=arg.arg,
                type_annotation=_unparse_annotation(arg.annotation),
                has_default=kw_default is not None,
                kind="keyword_only",
                position=pos_index,
            )
        )
        pos_index += 1

    if args.kwarg is not None:
        params.append(
            Parameter(
                name=args.kwarg.arg,
                type_annotation=_unparse_annotation(args.kwarg.annotation),
                has_default=True,
                kind="var_keyword",
                position=pos_index,
            )
        )

    return tuple(params)


def _extract_dunder_all(tree: ast.Module) -> set[str] | None:
    """Extract __all__ string literals if defined at module top level."""
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    return _string_sequence(stmt.value)
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id == "__all__"
            and stmt.value is not None
        ):
            return _string_sequence(stmt.value)
    return None


def _string_sequence(node: ast.AST) -> set[str] | None:
    """Extract a set of string constants from a List, Tuple, or Set AST node."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        names: set[str] = set()
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                names.add(elt.value)
        return names
    return None


def _has_staticmethod_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if a method is decorated with @staticmethod."""
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "staticmethod":
            return True
    return False


def _extract_symbols(tree: ast.Module, rel_file: str) -> list[ExportedSymbol]:
    """Extract exported functions, classes, methods, and constants from a Python module."""
    dunder_all = _extract_dunder_all(tree)
    symbols: list[ExportedSymbol] = []

    def is_exported(name: str) -> bool:
        if dunder_all is not None:
            return name in dunder_all
        return not name.startswith("_")

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not is_exported(stmt.name):
                continue
            symbols.append(
                ExportedSymbol(
                    name=stmt.name,
                    kind="function",
                    file_path=rel_file,
                    line=stmt.lineno,
                    language="python",
                    parameters=_extract_parameters(stmt.args),
                    return_type=_unparse_annotation(stmt.returns),
                    body_fingerprint=_compute_body_fingerprint(stmt.body),
                )
            )
        elif isinstance(stmt, ast.ClassDef):
            if not is_exported(stmt.name):
                continue
            init_params: tuple[Parameter, ...] = ()
            methods: list[ExportedSymbol] = []
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    skip_self = not _has_staticmethod_decorator(item)
                    params = _extract_parameters(item.args, skip_first=skip_self)
                    if item.name == "__init__":
                        init_params = params
                        methods.append(
                            ExportedSymbol(
                                name=f"{stmt.name}.__init__",
                                kind="method",
                                file_path=rel_file,
                                line=item.lineno,
                                language="python",
                                parameters=params,
                                return_type=_unparse_annotation(item.returns),
                                body_fingerprint=_compute_body_fingerprint(item.body),
                            )
                        )
                    elif not item.name.startswith("_"):
                        methods.append(
                            ExportedSymbol(
                                name=f"{stmt.name}.{item.name}",
                                kind="method",
                                file_path=rel_file,
                                line=item.lineno,
                                language="python",
                                parameters=params,
                                return_type=_unparse_annotation(item.returns),
                                body_fingerprint=_compute_body_fingerprint(item.body),
                            )
                        )
            symbols.append(
                ExportedSymbol(
                    name=stmt.name,
                    kind="class",
                    file_path=rel_file,
                    line=stmt.lineno,
                    language="python",
                    parameters=init_params,
                )
            )
            symbols.extend(methods)
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if (
                    isinstance(target, ast.Name)
                    and is_exported(target.id)
                    and (dunder_all is not None or target.id.isupper())
                ):
                    symbols.append(
                            ExportedSymbol(
                                name=target.id,
                                kind="constant",
                                file_path=rel_file,
                                line=stmt.lineno,
                                language="python",
                            )
                        )
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and is_exported(stmt.target.id)
        ) and (dunder_all is not None or stmt.target.id.isupper()):
            symbols.append(
                ExportedSymbol(
                    name=stmt.target.id,
                    kind="constant",
                    file_path=rel_file,
                    line=stmt.lineno,
                    language="python",
                    return_type=_unparse_annotation(stmt.annotation),
                )
            )

    return symbols


def _extract_imports(tree: ast.Module, rel_file: str) -> list[ImportSite]:
    """Extract all import and import-from statements in a Python module."""
    imports: list[ImportSite] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                imports.append(
                    ImportSite(
                        module=alias.name,
                        imported_names=(alias.name,),
                        aliases=((alias.name, local_name),),
                        file_path=rel_file,
                        line=node.lineno,
                        language="python",
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level
            mod = f"{prefix}{node.module or ''}"
            names = tuple(alias.name for alias in node.names)
            aliases = tuple(
                (alias.name, alias.asname or alias.name) for alias in node.names
            )
            imports.append(
                ImportSite(
                    module=mod,
                    imported_names=names,
                    aliases=aliases,
                    file_path=rel_file,
                    line=node.lineno,
                    language="python",
                )
            )
    return imports


def _extract_calls(tree: ast.Module, lines: list[str], rel_file: str) -> list[CallSite]:
    """Extract all function/method/constructor call sites in a Python module."""
    calls: list[CallSite] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            callee = _extract_dotted_name(node.func)
            if not callee:
                continue
            parts = callee.split(".")
            base_name = parts[0] if len(parts) > 1 else None
            kw_args = tuple(kw.arg for kw in node.keywords if kw.arg is not None)
            pos_count = sum(1 for arg in node.args if not isinstance(arg, ast.Starred))
            arg_count = pos_count + len(kw_args)
            line_idx = node.lineno - 1
            snippet = lines[line_idx].strip() if 0 <= line_idx < len(lines) else ""
            calls.append(
                CallSite(
                    callee_name=callee,
                    base_name=base_name,
                    file_path=rel_file,
                    line=node.lineno,
                    column=node.col_offset + 1,
                    arg_count=arg_count,
                    keyword_args=kw_args,
                    language="python",
                    snippet=snippet,
                )
            )
    return calls


def analyze_python_path(root: Path) -> ModuleAnalysis:
    """Analyze all Python files under root and return a ModuleAnalysis."""
    resolved = root.resolve()
    symbols: list[ExportedSymbol] = []
    imports: list[ImportSite] = []
    calls: list[CallSite] = []

    for file_path in _iter_python_files(resolved):
        if file_path.is_symlink() or not file_path.resolve().is_relative_to(resolved):
            continue
        source = file_path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source, filename=str(file_path))
        except SyntaxError:
            continue
        rel_file = _rel_path(file_path, resolved)
        lines = source.splitlines()
        symbols.extend(_extract_symbols(tree, rel_file))
        imports.extend(_extract_imports(tree, rel_file))
        calls.extend(_extract_calls(tree, lines, rel_file))

    return ModuleAnalysis(
        root_path=str(resolved),
        symbols=tuple(symbols),
        imports=tuple(imports),
        calls=tuple(calls),
    )
