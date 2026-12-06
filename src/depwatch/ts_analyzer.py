"""TypeScript and JavaScript AST analyzer using tree-sitter."""

from __future__ import annotations

import hashlib
from pathlib import Path

import tree_sitter_javascript as ts_js
import tree_sitter_typescript as ts_ts
from tree_sitter import Language, Node, Parser

from depwatch.models import (
    CallSite,
    ExportedSymbol,
    ImportSite,
    ModuleAnalysis,
    Parameter,
)
from depwatch.models import (
    Language as LangName,
)

IGNORED_DIRS = frozenset(
    {
        "node_modules",
        ".git",
        ".hg",
        ".svn",
        "dist",
        "build",
        ".next",
        "coverage",
        "__pycache__",
        ".venv",
        "venv",
    }
)

TS_EXTENSIONS = {".ts", ".tsx"}
JS_EXTENSIONS = {".js", ".jsx", ".mjs", ".cjs"}
ALL_EXTENSIONS = TS_EXTENSIONS | JS_EXTENSIONS

_TS_LANG = Language(ts_ts.language_typescript())
_TSX_LANG = Language(ts_ts.language_tsx())
_JS_LANG = Language(ts_js.language())


def get_parser_for_file(file_path: Path) -> tuple[Parser, LangName]:
    """Return a configured tree-sitter Parser and Language name for the given file."""
    suffix = file_path.suffix.lower()
    if suffix == ".tsx":
        return Parser(_TSX_LANG), "typescript"
    if suffix == ".ts":
        return Parser(_TS_LANG), "typescript"
    return Parser(_JS_LANG), "javascript"


def _iter_ts_files(root: Path) -> list[Path]:
    """Return sorted list of TS/JS files under root."""
    resolved_root = root.resolve()
    if root.is_symlink():
        return []
    if root.is_file():
        return [root] if root.suffix.lower() in ALL_EXTENSIONS else []
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            continue
        if not path.resolve().is_relative_to(resolved_root):
            continue
        if not path.is_file() or path.suffix.lower() not in ALL_EXTENSIONS:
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


def _node_text(node: Node | None, source_bytes: bytes) -> str:
    """Decode UTF-8 text for a tree-sitter node."""
    if node is None:
        return ""
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _compute_ts_body_fingerprint(body_node: Node | None, source_bytes: bytes) -> str | None:
    """Compute a structural fingerprint for a TS/JS function body."""
    if body_node is None:
        return None
    tokens: list[str] = []

    def walk(n: Node) -> None:
        if not n.children:
            if n.type not in ("comment", "identifier", "property_identifier"):
                tokens.append(_node_text(n, source_bytes))
            else:
                tokens.append(n.type)
        else:
            tokens.append(n.type)
            for child in n.children:
                walk(child)

    walk(body_node)
    if not tokens:
        return None
    return hashlib.sha256("|".join(tokens).encode("utf-8")).hexdigest()[:16]


def _extract_ts_parameters(params_node: Node | None, source_bytes: bytes) -> tuple[Parameter, ...]:
    """Extract Parameter objects from formal_parameters node."""
    if params_node is None:
        return ()
    params: list[Parameter] = []
    pos = 0
    for child in params_node.children:
        if child.type in ("(", ")", ","):
            continue
        name: str | None = None
        type_ann: str | None = None
        has_default = False
        kind = "positional"

        if child.type == "identifier":
            name = _node_text(child, source_bytes)
        elif child.type in ("required_parameter", "optional_parameter"):
            is_optional = child.type == "optional_parameter"
            for sub in child.children:
                if sub.type == "identifier":
                    name = _node_text(sub, source_bytes)
                elif sub.type == "rest_pattern":
                    kind = "var_positional"
                    has_default = True
                    for rsub in sub.children:
                        if rsub.type == "identifier":
                            name = _node_text(rsub, source_bytes)
                elif sub.type == "type_annotation":
                    raw = _node_text(sub, source_bytes).lstrip(":").strip()
                    type_ann = raw or None
                elif sub.type == "=":
                    has_default = True
            if is_optional:
                has_default = True
        elif child.type == "assignment_pattern":
            has_default = True
            left = child.child_by_field_name("left")
            if left is not None:
                name = _node_text(left, source_bytes)
        elif child.type == "rest_pattern":
            kind = "var_positional"
            has_default = True
            for sub in child.children:
                if sub.type == "identifier":
                    name = _node_text(sub, source_bytes)

        if name:
            params.append(
                Parameter(
                    name=name,
                    type_annotation=type_ann,
                    has_default=has_default,
                    kind=kind,
                    position=pos,
                )
            )
            pos += 1
    return tuple(params)


def _extract_return_type(node: Node, source_bytes: bytes) -> str | None:
    """Extract return type annotation from a TS function/method node."""
    ret = node.child_by_field_name("return_type")
    if ret is None:
        return None
    text = _node_text(ret, source_bytes).lstrip(":").strip()
    return text or None


def _extract_function_symbol(
    node: Node,
    name: str,
    rel_file: str,
    lang: LangName,
    source_bytes: bytes,
    kind: str = "function",
) -> ExportedSymbol:
    """Build an ExportedSymbol from a function/method/arrow_function node."""
    params_node = node.child_by_field_name("parameters")
    body_node = node.child_by_field_name("body")
    return ExportedSymbol(
        name=name,
        kind=kind,  # type: ignore[arg-type]
        file_path=rel_file,
        line=node.start_point[0] + 1,
        language=lang,
        parameters=_extract_ts_parameters(params_node, source_bytes),
        return_type=_extract_return_type(node, source_bytes),
        body_fingerprint=_compute_ts_body_fingerprint(body_node, source_bytes),
    )


def _extract_class_symbols(
    class_node: Node,
    class_name: str,
    rel_file: str,
    lang: LangName,
    source_bytes: bytes,
) -> list[ExportedSymbol]:
    """Extract a class symbol and its public methods."""
    symbols: list[ExportedSymbol] = []
    constructor_params: tuple[Parameter, ...] = ()
    methods: list[ExportedSymbol] = []

    body = class_node.child_by_field_name("body")
    if body is not None:
        for member in body.children:
            if member.type == "method_definition":
                name_node = member.child_by_field_name("name")
                method_name = _node_text(name_node, source_bytes)
                if not method_name:
                    continue
                is_private = any(
                    _node_text(c, source_bytes) == "private"
                    for c in member.children
                    if c.type == "accessibility_modifier"
                )
                if is_private or method_name.startswith("_"):
                    continue
                sym = _extract_function_symbol(
                    member,
                    f"{class_name}.{method_name}",
                    rel_file,
                    lang,
                    source_bytes,
                    kind="method",
                )
                if method_name == "constructor":
                    constructor_params = sym.parameters
                methods.append(sym)

    symbols.append(
        ExportedSymbol(
            name=class_name,
            kind="class",
            file_path=rel_file,
            line=class_node.start_point[0] + 1,
            language=lang,
            parameters=constructor_params,
        )
    )
    symbols.extend(methods)
    return symbols


def _extract_exports(
    root_node: Node, rel_file: str, lang: LangName, source_bytes: bytes
) -> list[ExportedSymbol]:
    """Extract exported symbols from a TS/JS module."""
    symbols: list[ExportedSymbol] = []
    top_level_decls: dict[str, Node] = {}

    for child in root_node.children:
        if child.type in ("function_declaration", "class_declaration"):
            name_node = child.child_by_field_name("name")
            if name_node is not None:
                top_level_decls[_node_text(name_node, source_bytes)] = child
        elif child.type in ("lexical_declaration", "variable_declaration"):
            for decl in child.children:
                if decl.type == "variable_declarator":
                    name_node = decl.child_by_field_name("name")
                    if name_node is not None:
                        top_level_decls[_node_text(name_node, source_bytes)] = decl

    for child in root_node.children:
        if child.type != "export_statement":
            continue
        is_default = any(c.type == "default" for c in child.children)
        for sub in child.children:
            if sub.type == "function_declaration":
                name_node = sub.child_by_field_name("name")
                name = _node_text(name_node, source_bytes) or ("default" if is_default else "")
                if name:
                    symbols.append(
                        _extract_function_symbol(sub, name, rel_file, lang, source_bytes)
                    )
            elif sub.type == "class_declaration":
                name_node = sub.child_by_field_name("name")
                name = _node_text(name_node, source_bytes) or ("default" if is_default else "")
                if name:
                    symbols.extend(
                        _extract_class_symbols(sub, name, rel_file, lang, source_bytes)
                    )
            elif sub.type in ("lexical_declaration", "variable_declaration"):
                for decl in sub.children:
                    if decl.type != "variable_declarator":
                        continue
                    name_node = decl.child_by_field_name("name")
                    val_node = decl.child_by_field_name("value")
                    name = _node_text(name_node, source_bytes)
                    if not name:
                        continue
                    if val_node is not None and val_node.type in (
                        "arrow_function",
                        "function_expression",
                        "function",
                    ):
                        symbols.append(
                            _extract_function_symbol(
                                val_node, name, rel_file, lang, source_bytes
                            )
                        )
                    else:
                        symbols.append(
                            ExportedSymbol(
                                name=name,
                                kind="constant",
                                file_path=rel_file,
                                line=decl.start_point[0] + 1,
                                language=lang,
                            )
                        )
            elif sub.type == "export_clause":
                for spec in sub.children:
                    if spec.type == "export_specifier":
                        orig_node = spec.child_by_field_name("name")
                        alias_node = spec.child_by_field_name("alias")
                        orig_name = _node_text(orig_node, source_bytes)
                        export_name = _node_text(alias_node, source_bytes) or orig_name
                        decl_node = top_level_decls.get(orig_name)
                        if decl_node is None:
                            if export_name:
                                symbols.append(
                                    ExportedSymbol(
                                        name=export_name,
                                        kind="constant",
                                        file_path=rel_file,
                                        line=spec.start_point[0] + 1,
                                        language=lang,
                                    )
                                )
                        elif decl_node.type == "function_declaration":
                            symbols.append(
                                _extract_function_symbol(
                                    decl_node, export_name, rel_file, lang, source_bytes
                                )
                            )
                        elif decl_node.type == "class_declaration":
                            symbols.extend(
                                _extract_class_symbols(
                                    decl_node, export_name, rel_file, lang, source_bytes
                                )
                            )
                        elif decl_node.type == "variable_declarator":
                            val_node = decl_node.child_by_field_name("value")
                            if val_node is not None and val_node.type in (
                                "arrow_function",
                                "function_expression",
                                "function",
                            ):
                                symbols.append(
                                    _extract_function_symbol(
                                        val_node, export_name, rel_file, lang, source_bytes
                                    )
                                )
                            else:
                                symbols.append(
                                    ExportedSymbol(
                                        name=export_name,
                                        kind="constant",
                                        file_path=rel_file,
                                        line=decl_node.start_point[0] + 1,
                                        language=lang,
                                    )
                                )

    return symbols


def _extract_imports(
    root_node: Node, rel_file: str, lang: LangName, source_bytes: bytes
) -> list[ImportSite]:
    """Extract ES module imports and CommonJS require() calls."""
    imports: list[ImportSite] = []

    def walk(node: Node) -> None:
        if node.type == "import_statement":
            source_node = node.child_by_field_name("source")
            mod = _node_text(source_node, source_bytes).strip("'\"")
            names: list[str] = []
            aliases: list[tuple[str, str]] = []
            for sub in node.children:
                if sub.type == "import_clause":
                    for clause_child in sub.children:
                        if clause_child.type == "identifier":
                            local = _node_text(clause_child, source_bytes)
                            names.append("default")
                            aliases.append(("default", local))
                        elif clause_child.type == "namespace_import":
                            for ns_sub in clause_child.children:
                                if ns_sub.type == "identifier":
                                    local = _node_text(ns_sub, source_bytes)
                                    names.append("*")
                                    aliases.append(("*", local))
                        elif clause_child.type == "named_imports":
                            for spec in clause_child.children:
                                if spec.type == "import_specifier":
                                    orig = _node_text(
                                        spec.child_by_field_name("name"), source_bytes
                                    )
                                    alias = _node_text(
                                        spec.child_by_field_name("alias"), source_bytes
                                    )
                                    if orig:
                                        names.append(orig)
                                        aliases.append((orig, alias or orig))
            if mod:
                imports.append(
                    ImportSite(
                        module=mod,
                        imported_names=tuple(names),
                        aliases=tuple(aliases),
                        file_path=rel_file,
                        line=node.start_point[0] + 1,
                        language=lang,
                    )
                )
        elif node.type == "variable_declarator":
            val_node = node.child_by_field_name("value")
            name_node = node.child_by_field_name("name")
            if val_node is not None and val_node.type == "call_expression":
                fn_node = val_node.child_by_field_name("function")
                if _node_text(fn_node, source_bytes) == "require":
                    args_node = val_node.child_by_field_name("arguments")
                    mod = ""
                    if args_node is not None:
                        for arg in args_node.children:
                            if arg.type == "string":
                                mod = _node_text(arg, source_bytes).strip("'\"")
                                break
                    if mod and name_node is not None:
                        names = []
                        aliases = []
                        if name_node.type == "identifier":
                            local = _node_text(name_node, source_bytes)
                            names.append("*")
                            aliases.append(("*", local))
                        elif name_node.type == "object_pattern":
                            for pat in name_node.children:
                                if pat.type == "shorthand_property_identifier_pattern":
                                    n = _node_text(pat, source_bytes)
                                    names.append(n)
                                    aliases.append((n, n))
                                elif pat.type == "pair_pattern":
                                    k = _node_text(pat.child_by_field_name("key"), source_bytes)
                                    v = _node_text(pat.child_by_field_name("value"), source_bytes)
                                    if k and v:
                                        names.append(k)
                                        aliases.append((k, v))
                        imports.append(
                            ImportSite(
                                module=mod,
                                imported_names=tuple(names),
                                aliases=tuple(aliases),
                                file_path=rel_file,
                                line=node.start_point[0] + 1,
                                language=lang,
                            )
                        )
        for child in node.children:
            walk(child)

    walk(root_node)
    return imports


def _count_call_args(args_node: Node | None) -> int:
    """Count argument expressions inside a tree-sitter arguments node."""
    if args_node is None:
        return 0
    return sum(
        1
        for child in args_node.children
        if child.type not in ("(", ")", ",", "comment")
    )


def _extract_calls(
    root_node: Node,
    lines: list[str],
    rel_file: str,
    lang: LangName,
    source_bytes: bytes,
) -> list[CallSite]:
    """Extract call_expression and new_expression call sites from a TS/JS AST."""
    calls: list[CallSite] = []

    def walk(node: Node) -> None:
        if node.type == "call_expression":
            fn_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            callee = _node_text(fn_node, source_bytes).strip()
            if callee and callee != "require":
                parts = callee.split(".")
                base_name = parts[0] if len(parts) > 1 else None
                line_num = node.start_point[0] + 1
                snippet = lines[line_num - 1].strip() if 0 <= line_num - 1 < len(lines) else ""
                calls.append(
                    CallSite(
                        callee_name=callee,
                        base_name=base_name,
                        file_path=rel_file,
                        line=line_num,
                        column=node.start_point[1] + 1,
                        arg_count=_count_call_args(args_node),
                        keyword_args=(),
                        language=lang,
                        snippet=snippet,
                    )
                )
        elif node.type == "new_expression":
            ctor_node = node.child_by_field_name("constructor")
            args_node = node.child_by_field_name("arguments")
            callee = _node_text(ctor_node, source_bytes).strip()
            if callee:
                parts = callee.split(".")
                base_name = parts[0] if len(parts) > 1 else None
                line_num = node.start_point[0] + 1
                snippet = lines[line_num - 1].strip() if 0 <= line_num - 1 < len(lines) else ""
                calls.append(
                    CallSite(
                        callee_name=callee,
                        base_name=base_name,
                        file_path=rel_file,
                        line=line_num,
                        column=node.start_point[1] + 1,
                        arg_count=_count_call_args(args_node),
                        keyword_args=(),
                        language=lang,
                        snippet=snippet,
                    )
                )

        for child in node.children:
            walk(child)

    walk(root_node)
    return calls


def analyze_ts_path(root: Path) -> ModuleAnalysis:
    """Analyze all TypeScript and JavaScript files under root."""
    resolved = root.resolve()
    symbols: list[ExportedSymbol] = []
    imports: list[ImportSite] = []
    calls: list[CallSite] = []

    for file_path in _iter_ts_files(resolved):
        if file_path.is_symlink() or not file_path.resolve().is_relative_to(resolved):
            continue
        source = file_path.read_text(encoding="utf-8", errors="replace")
        source_bytes = source.encode("utf-8")
        parser, lang = get_parser_for_file(file_path)
        tree = parser.parse(source_bytes)
        rel_file = _rel_path(file_path, resolved)
        lines = source.splitlines()

        symbols.extend(_extract_exports(tree.root_node, rel_file, lang, source_bytes))
        imports.extend(_extract_imports(tree.root_node, rel_file, lang, source_bytes))
        calls.extend(_extract_calls(tree.root_node, lines, rel_file, lang, source_bytes))

    return ModuleAnalysis(
        root_path=str(resolved),
        symbols=tuple(symbols),
        imports=tuple(imports),
        calls=tuple(calls),
    )
