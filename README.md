# depwatch

**AST-Level Breaking-Change & Supply-Chain Impact Analyzer** for Python (`.py`) and TypeScript/JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`).

`depwatch` compares two versions of a dependency or local module at the AST level, detects API breaking changes and newly introduced high-risk supply-chain capabilities, and traces exact `file:line` call and import sites in your consumer repository.

## Architecture

```mermaid
flowchart LR
    OLD["Old Dependency / Module"] --> PY["py_analyzer (stdlib ast)"]
    OLD --> TS["ts_analyzer (tree-sitter)"]
    NEW["New Dependency / Module"] --> PY
    NEW --> TS
    REPO["Consumer Repo (--repo)"] --> PY
    REPO --> TS

    PY --> DIFF["diff_engine"]
    TS --> DIFF
    OLD --> CAP["capability_scanner"]
    NEW --> CAP

    DIFF --> TRACE["impact_tracer"]
    PY --> TRACE
    TS --> TRACE

    DIFF --> REP["reporters (Terminal / JSON / SARIF v2.1.0)"]
    TRACE --> REP
    CAP --> REP
```

## Features

- **Multi-Language AST Analysis**: Uses Python stdlib `ast` for `.py` and `tree-sitter` (`tree-sitter-typescript`, `tree-sitter-javascript`) for `.ts`, `.tsx`, `.js`, `.jsx`.
- **Breaking-Change Detection**:
  - Removed or renamed exported symbols (functions, classes, methods, constants)
  - Signature changes: removed parameters, added required parameters without defaults, reordered positional parameters, renamed parameters, and changed parameter type annotations
- **Exact `file:line` Impact Tracing**: Maps consumer repository imports, aliases, namespace imports, and call sites to every breaking change.
- **Supply-Chain Capability Diffing**: Flags only *newly introduced* high-risk capabilities in `new` vs `old`:
  - Process execution (`subprocess.*`, `os.system`, `os.popen`, `child_process.exec`/`spawn`)
  - Dynamic code evaluation (`eval`, `exec`, `compile`, `new Function`)
  - Network access (`requests`, `httpx`, `urllib`, `socket`, `fetch`, `http.request`, `axios`)
  - Filesystem writes (`open(..., 'w'/'a')`, `Path.write_text`/`write_bytes`, `fs.writeFile*`, `fs.unlink*`)
- **CI-Ready Outputs**: Rich terminal tables, JSON (`--format json`), SARIF v2.1.0 (`--format sarif`), and non-zero exit codes (`--fail-on-breaking`, `--fail-on-capability`).

## Quickstart

```bash
cd depwatch
pip install -e .
```

### CLI Examples

Compare two dependency versions and trace impact in a consumer repository:

```bash
depwatch diff ./vendor/sdk-v1 ./vendor/sdk-v2 --repo ./my-app
```

Gate CI with SARIF v2.1.0 output:

```bash
depwatch diff ./old_pkg ./new_pkg --repo ./app --format sarif --out depwatch.sarif --fail-on-breaking --fail-on-capability
```

Generate a JSON report to stdout:

```bash
depwatch diff ./old_pkg ./new_pkg --repo ./app --format json
```

Scan a single package for supply-chain capabilities:

```bash
depwatch scan ./vendor/new_pkg --fail-on-capability
```

## Verification

Measured test run:

```text
$ pytest -v
============================= 21 passed in 0.69s ==============================

$ ruff check .
All checks passed!
```
