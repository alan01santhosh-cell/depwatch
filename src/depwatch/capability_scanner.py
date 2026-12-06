"""AST-level supply-chain capability scanner for Python and TypeScript/JavaScript."""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

from tree_sitter import Node

from depwatch.models import CapabilityCategory, CapabilityFinding, Severity
from depwatch.py_analyzer import _extract_dotted_name, _iter_python_files, _rel_path
from depwatch.ts_analyzer import _iter_ts_files, _node_text, get_parser_for_file

_PY_PROCESS_APIS = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "os.system",
        "os.popen",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnv",
        "os.spawnve",
        "os.execl",
        "os.execle",
        "os.execv",
        "os.execve",
    }
)

_PY_EVAL_APIS = frozenset({"eval", "exec", "compile"})

_PY_NETWORK_APIS = frozenset(
    {
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.patch",
        "requests.head",
        "requests.request",
        "requests.Session",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.delete",
        "httpx.patch",
        "httpx.request",
        "httpx.Client",
        "httpx.AsyncClient",
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
        "socket.socket",
        "socket.create_connection",
        "aiohttp.ClientSession",
    }
)

_PY_FS_WRITE_APIS = frozenset(
    {
        "os.remove",
        "os.unlink",
        "shutil.rmtree",
        "Path.write_text",
        "Path.write_bytes",
    }
)

_TS_PROCESS_APIS = frozenset(
    {
        "child_process.exec",
        "child_process.execSync",
        "child_process.spawn",
        "child_process.spawnSync",
        "child_process.execFile",
        "child_process.execFileSync",
        "child_process.fork",
    }
)

_TS_CHILD_PROCESS_FUNCS = frozenset(
    {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"}
)

_TS_NETWORK_APIS = frozenset(
    {
        "fetch",
        "http.request",
        "http.get",
        "https.request",
        "https.get",
        "axios",
        "axios.get",
        "axios.post",
        "axios.put",
        "axios.delete",
        "axios.patch",
        "axios.request",
    }
)

_TS_FS_WRITE_APIS = frozenset(
    {
        "fs.writeFile",
        "fs.writeFileSync",
        "fs.appendFile",
        "fs.appendFileSync",
        "fs.unlink",
        "fs.unlinkSync",
        "fs.rm",
        "fs.rmSync",
        "fs.promises.writeFile",
        "fs.promises.appendFile",
        "fs.promises.unlink",
        "fs.promises.rm",
    }
)

_TS_FS_PROMISES_FUNCS = frozenset({"writeFile", "appendFile", "unlink", "rm"})


def _severity_for(category: CapabilityCategory) -> Severity:
    if category in ("process_execution", "dynamic_eval"):
        return "error"
    return "warning"


def _is_python_write_open(node: ast.Call) -> bool:
    """Return True if an open(...) call specifies a write/append/create mode."""
    mode_node: ast.AST | None = None
    if len(node.args) >= 2:
        mode_node = node.args[1]
    else:
        for kw in node.keywords:
            if kw.arg == "mode":
                mode_node = kw.value
                break
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return any(flag in mode_node.value for flag in ("w", "a", "x", "+"))
    return False


def _collect_py_import_aliases(tree: ast.Module) -> dict[str, str]:
    """Map local names to canonical module/symbol names in Python."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases


def _resolve_py_callee(callee: str, aliases: dict[str, str]) -> str:
    """Resolve aliased Python call targets to canonical dotted names."""
    parts = callee.split(".")
    if parts[0] in aliases:
        resolved_base = aliases[parts[0]]
        if len(parts) == 1:
            return resolved_base
        return f"{resolved_base}.{'.'.join(parts[1:])}"
    return callee


def _scan_python_file(file_path: Path, root: Path) -> list[CapabilityFinding]:
    """Scan a single Python file AST for high-risk capabilities."""
    source = file_path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=str(file_path))
    except SyntaxError:
        return []

    rel_file = _rel_path(file_path, root)
    lines = source.splitlines()
    aliases = _collect_py_import_aliases(tree)
    findings: list[CapabilityFinding] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        raw_callee = _extract_dotted_name(node.func)
        if not raw_callee:
            continue
        callee = _resolve_py_callee(raw_callee, aliases)
        line_num = node.lineno
        snippet = lines[line_num - 1].strip() if 0 <= line_num - 1 < len(lines) else ""
        col = node.col_offset + 1

        category: CapabilityCategory | None = None
        if callee in _PY_PROCESS_APIS:
            category = "process_execution"
        elif callee in _PY_EVAL_APIS:
            category = "dynamic_eval"
        elif callee in _PY_NETWORK_APIS:
            category = "network_access"
        elif (
            callee in _PY_FS_WRITE_APIS
            or callee.endswith((".write_text", ".write_bytes"))
            or (callee == "open" and _is_python_write_open(node))
        ):
            category = "filesystem_write"

        if category is not None:
            findings.append(
                CapabilityFinding(
                    category=category,
                    api_name=callee,
                    file_path=rel_file,
                    line=line_num,
                    column=col,
                    snippet=snippet,
                    severity=_severity_for(category),
                )
            )

    return findings


def _collect_ts_import_aliases(root_node: Node, source_bytes: bytes) -> dict[str, str]:
    """Map local imported identifiers to canonical module/symbol names in TS/JS."""
    aliases: dict[str, str] = {}

    def walk(node: Node) -> None:
        if node.type == "import_statement":
            mod = _node_text(node.child_by_field_name("source"), source_bytes).strip("'\"")
            mod = mod.removeprefix("node:")
            for sub in node.children:
                if sub.type == "import_clause":
                    for cc in sub.children:
                        if cc.type == "identifier":
                            aliases[_node_text(cc, source_bytes)] = mod
                        elif cc.type == "namespace_import":
                            for ns in cc.children:
                                if ns.type == "identifier":
                                    aliases[_node_text(ns, source_bytes)] = mod
                        elif cc.type == "named_imports":
                            for spec in cc.children:
                                if spec.type == "import_specifier":
                                    orig = _node_text(
                                        spec.child_by_field_name("name"), source_bytes
                                    )
                                    alias = _node_text(
                                        spec.child_by_field_name("alias"), source_bytes
                                    )
                                    if orig:
                                        aliases[alias or orig] = f"{mod}.{orig}"
        elif node.type == "variable_declarator":
            val = node.child_by_field_name("value")
            name_node = node.child_by_field_name("name")
            if val is not None and val.type == "call_expression":
                fn = _node_text(val.child_by_field_name("function"), source_bytes)
                if fn == "require":
                    args = val.child_by_field_name("arguments")
                    mod = ""
                    if args is not None:
                        for arg in args.children:
                            if arg.type == "string":
                                raw_mod = _node_text(arg, source_bytes).strip("'\"")
                                mod = raw_mod.removeprefix("node:")
                                break
                    if mod and name_node is not None:
                        if name_node.type == "identifier":
                            aliases[_node_text(name_node, source_bytes)] = mod
                        elif name_node.type == "object_pattern":
                            for pat in name_node.children:
                                if pat.type == "shorthand_property_identifier_pattern":
                                    n = _node_text(pat, source_bytes)
                                    aliases[n] = f"{mod}.{n}"
        for child in node.children:
            walk(child)

    walk(root_node)
    return aliases


def _resolve_ts_callee(callee: str, aliases: dict[str, str]) -> str:
    """Resolve aliased TS/JS call targets to canonical dotted names."""
    parts = callee.split(".")
    if parts[0] in aliases:
        base = aliases[parts[0]]
        if len(parts) == 1:
            return base
        return f"{base}.{'.'.join(parts[1:])}"
    return callee


def _scan_ts_file(file_path: Path, root: Path) -> list[CapabilityFinding]:
    """Scan a single TS/JS file AST for high-risk capabilities."""
    source = file_path.read_text(encoding="utf-8", errors="replace")
    source_bytes = source.encode("utf-8")
    parser, _ = get_parser_for_file(file_path)
    tree = parser.parse(source_bytes)
    rel_file = _rel_path(file_path, root)
    lines = source.splitlines()
    aliases = _collect_ts_import_aliases(tree.root_node, source_bytes)
    findings: list[CapabilityFinding] = []

    def walk(node: Node) -> None:
        if node.type == "call_expression":
            raw_callee = _node_text(node.child_by_field_name("function"), source_bytes).strip()
            if raw_callee:
                callee = _resolve_ts_callee(raw_callee, aliases)
                line_num = node.start_point[0] + 1
                col = node.start_point[1] + 1
                snippet = lines[line_num - 1].strip() if 0 <= line_num - 1 < len(lines) else ""
                category: CapabilityCategory | None = None

                if callee in _TS_PROCESS_APIS or (
                    callee.startswith("child_process.")
                    and callee.split(".")[-1] in _TS_CHILD_PROCESS_FUNCS
                ):
                    category = "process_execution"
                elif callee in ("eval", "Function"):
                    category = "dynamic_eval"
                elif callee in _TS_NETWORK_APIS:
                    category = "network_access"
                elif callee in _TS_FS_WRITE_APIS or (
                    callee.startswith("fs/promises.")
                    and callee.split(".")[-1] in _TS_FS_PROMISES_FUNCS
                ):
                    category = "filesystem_write"

                if category is not None:
                    findings.append(
                        CapabilityFinding(
                            category=category,
                            api_name=callee,
                            file_path=rel_file,
                            line=line_num,
                            column=col,
                            snippet=snippet,
                            severity=_severity_for(category),
                        )
                    )
        elif node.type == "new_expression":
            ctor = _node_text(node.child_by_field_name("constructor"), source_bytes).strip()
            if ctor == "Function":
                line_num = node.start_point[0] + 1
                col = node.start_point[1] + 1
                snippet = lines[line_num - 1].strip() if 0 <= line_num - 1 < len(lines) else ""
                findings.append(
                    CapabilityFinding(
                        category="dynamic_eval",
                        api_name="new Function",
                        file_path=rel_file,
                        line=line_num,
                        column=col,
                        snippet=snippet,
                        severity="error",
                    )
                )

        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return findings


def scan_capabilities(root: Path) -> tuple[CapabilityFinding, ...]:
    """Scan all supported source files under root for high-risk capabilities."""
    resolved = root.resolve()
    findings: list[CapabilityFinding] = []
    for py_file in _iter_python_files(resolved):
        findings.extend(_scan_python_file(py_file, resolved))
    for ts_file in _iter_ts_files(resolved):
        findings.extend(_scan_ts_file(ts_file, resolved))
    return tuple(findings)


def diff_capabilities(old_path: Path, new_path: Path) -> tuple[CapabilityFinding, ...]:
    """Return only capabilities newly introduced in new_path compared to old_path."""
    old_findings = scan_capabilities(old_path)
    new_findings = scan_capabilities(new_path)

    old_counts: Counter[tuple[CapabilityCategory, str, str]] = Counter(
        (f.category, f.api_name, f.file_path) for f in old_findings
    )

    newly_introduced: list[CapabilityFinding] = []
    for finding in new_findings:
        key = (finding.category, finding.api_name, finding.file_path)
        if old_counts[key] > 0:
            old_counts[key] -= 1
        else:
            newly_introduced.append(finding)

    return tuple(newly_introduced)
