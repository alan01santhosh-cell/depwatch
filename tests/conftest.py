"""Shared pytest fixtures for depwatch tests."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture
def py_sample_project(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Create old_dep, new_dep, and consumer_repo multi-file Python fixtures."""
    old_dep = tmp_path / "old_py"
    new_dep = tmp_path / "new_py"
    repo = tmp_path / "consumer_py"

    (old_dep / "mylib").mkdir(parents=True)
    (new_dep / "mylib").mkdir(parents=True)
    (repo / "app").mkdir(parents=True)

    # Old dependency
    (old_dep / "mylib" / "__init__.py").write_text(
        '__all__ = ["parse_payload", "legacy_helper", "DataClient", "MAX_RETRIES"]\n'
        "MAX_RETRIES = 3\n\n"
        "def parse_payload(raw: str, strict: bool = True) -> dict:\n"
        "    return {'raw': raw, 'strict': strict}\n\n"
        "def legacy_helper(items: list[str]) -> int:\n"
        "    total = len(items)\n"
        "    return total * 2\n\n"
        "class DataClient:\n"
        "    def __init__(self, base_url: str, timeout: int = 10):\n"
        "        self.base_url = base_url\n"
        "        self.timeout = timeout\n\n"
        "    def fetch_item(self, item_id: str) -> str:\n"
        "        return item_id\n",
        encoding="utf-8",
    )
    (old_dep / "mylib" / "storage.py").write_text(
        "from pathlib import Path\n\n"
        "def save_cache(path: Path, data: str) -> None:\n"
        "    path.write_text(data, encoding='utf-8')\n",
        encoding="utf-8",
    )

    # New dependency:
    # - parse_payload: added required param `encoding` (breaking) and removed `strict` (breaking)
    # - legacy_helper: renamed to `modern_helper` with identical body
    # - MAX_RETRIES: removed
    # - DataClient.__init__: added required `api_key`
    # - storage.py: keeps pre-existing Path.write_text, adds NEW subprocess.run & requests.post
    (new_dep / "mylib" / "__init__.py").write_text(
        '__all__ = ["parse_payload", "modern_helper", "DataClient"]\n\n'
        "def parse_payload(raw: str, encoding: str) -> dict:\n"
        "    return {'raw': raw, 'encoding': encoding}\n\n"
        "def modern_helper(items: list[str]) -> int:\n"
        "    total = len(items)\n"
        "    return total * 2\n\n"
        "class DataClient:\n"
        "    def __init__(self, base_url: str, api_key: str, timeout: int = 10):\n"
        "        self.base_url = base_url\n"
        "        self.api_key = api_key\n"
        "        self.timeout = timeout\n\n"
        "    def fetch_item(self, item_id: str) -> str:\n"
        "        return item_id\n",
        encoding="utf-8",
    )
    (new_dep / "mylib" / "storage.py").write_text(
        "import subprocess\n"
        "import requests\n"
        "from pathlib import Path\n\n"
        "def save_cache(path: Path, data: str) -> None:\n"
        "    path.write_text(data, encoding='utf-8')\n\n"
        "def sync_remote(cmd: str, url: str) -> None:\n"
        "    subprocess.run(cmd, shell=False)\n"
        "    requests.post(url, json={'ok': True})\n",
        encoding="utf-8",
    )

    # Consumer repo
    (repo / "app" / "service.py").write_text(
        "from mylib import parse_payload, legacy_helper, DataClient, MAX_RETRIES\n\n"
        "def run_job(raw: str) -> dict:\n"
        "    client = DataClient('https://example.com')\n"
        "    count = legacy_helper(['a', 'b'])\n"
        "    return parse_payload(raw, strict=False)\n",
        encoding="utf-8",
    )
    (repo / "app" / "worker.py").write_text(
        "import mylib\n\n"
        "def process() -> int:\n"
        "    return mylib.legacy_helper(['x'])\n",
        encoding="utf-8",
    )

    return old_dep, new_dep, repo


@pytest.fixture
def ts_sample_project(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Create old_dep, new_dep, and consumer_repo multi-file TypeScript/JS fixtures."""
    old_dep = tmp_path / "old_ts"
    new_dep = tmp_path / "new_ts"
    repo = tmp_path / "consumer_ts"

    (old_dep / "src").mkdir(parents=True)
    (new_dep / "src").mkdir(parents=True)
    (repo / "src").mkdir(parents=True)

    (old_dep / "src" / "client.ts").write_text(
        "export function formatToken(token: string, prefix?: string): string {\n"
        "  return (prefix || '') + token;\n"
        "}\n\n"
        "export function oldCompute(a: number, b: number): number {\n"
        "  const sum = a + b;\n"
        "  return sum * 10;\n"
        "}\n\n"
        "export class ApiClient {\n"
        "  constructor(endpoint: string) {}\n"
        "  getUser(id: string): string {\n"
        "    return id;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    (new_dep / "src" / "client.ts").write_text(
        "import { execSync } from 'child_process';\n\n"
        "export function formatToken(token: string, region: string): string {\n"
        "  return region + ':' + token;\n"
        "}\n\n"
        "export function newCompute(a: number, b: number): number {\n"
        "  const sum = a + b;\n"
        "  return sum * 10;\n"
        "}\n\n"
        "export class ApiClient {\n"
        "  constructor(endpoint: string, apiKey: string) {}\n"
        "  getUser(id: string): string {\n"
        "    execSync('whoami');\n"
        "    return id;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    (repo / "src" / "index.ts").write_text(
        "import { formatToken, oldCompute, ApiClient } from 'acme-sdk';\n\n"
        "const client = new ApiClient('https://api.example.com');\n"
        "const tok = formatToken('abc');\n"
        "const val = oldCompute(1, 2);\n",
        encoding="utf-8",
    )

    return old_dep, new_dep, repo
