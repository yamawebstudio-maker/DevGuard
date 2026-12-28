"""Project traversal and Python syntax validation."""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from .security import scan_file

IGNORED_DIRS = {
    ".git", ".venv", "venv", "__pycache__", "node_modules",
    "dist", "build", ".pytest_cache", ".mypy_cache", ".tox",
}
MAX_FILE_SIZE = 1_000_000


def scan_project(directory: str | Path = ".") -> dict[str, Any]:
    """Scan Python files under *directory* and return a JSON-serializable result."""
    root = Path(directory).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    findings: list[dict[str, Any]] = []
    files_scanned = 0
    files_skipped = 0

    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root)
        if any(part in IGNORED_DIRS for part in relative.parts):
            continue
        try:
            if path.stat().st_size > MAX_FILE_SIZE:
                files_skipped += 1
                findings.append({
                    "rule_id": "file-too-large",
                    "severity": "low",
                    "message": "File exceeds the 1 MB scan limit and was skipped.",
                    "file": relative.as_posix(),
                    "line": 1,
                })
                continue
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            files_skipped += 1
            findings.append({
                "rule_id": "file-read-error",
                "severity": "low",
                "message": "File could not be read as UTF-8 and was skipped.",
                "file": relative.as_posix(),
                "line": 1,
            })
            continue

        files_scanned += 1
        try:
            ast.parse(source, filename=relative.as_posix())
        except SyntaxError as exc:
            findings.append({
                "rule_id": "python-syntax-error",
                "severity": "medium",
                "message": exc.msg,
                "file": relative.as_posix(),
                "line": exc.lineno or 1,
            })
            continue

        findings.extend(scan_file(path, relative.as_posix()))

    return {
        "project": root.name,
        "root": str(root),
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "total_findings": len(findings),
        "findings": findings,
    }
