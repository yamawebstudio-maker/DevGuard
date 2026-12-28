"""Heuristic security checks for common mistakes in Python source code."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

SECRET_PATTERNS = (
    ("possible-api-key", re.compile(r"""(?i)\b(?:api[_-]?key|access[_-]?token|token)\b\s*[:=]\s*['"][A-Za-z0-9_\-]{12,}['"]""")),
    ("possible-password", re.compile(r"""(?i)\bpassword\b\s*[:=]\s*['"][^'"]{4,}['"]""")),
    ("possible-secret", re.compile(r"""(?i)\b(?:secret|client_secret)\b\s*[:=]\s*['"][^'"]{8,}['"]""")),
    ("private-key-marker", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

DANGEROUS_CALLS = {"eval", "exec"}
REVIEW_CALLS = {"pickle.loads", "yaml.load", "subprocess.Popen"}


def scan_secrets(source: str, path: str = "<memory>") -> list[dict[str, Any]]:
    """Find likely hard-coded credentials. Results are heuristic, not proof."""
    findings: list[dict[str, Any]] = []
    for line_number, line in enumerate(source.splitlines(), start=1):
        for rule_id, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append({
                    "rule_id": rule_id,
                    "severity": "high",
                    "message": "Possible hard-coded credential detected.",
                    "file": path,
                    "line": line_number,
                })
                break
    return findings


def scan_risky_calls(source: str, path: str = "<memory>") -> list[dict[str, Any]]:
    """Inspect Python AST for calls that deserve a manual security review."""
    import ast

    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError:
        return []

    findings: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            name = node.func.id
            if name in DANGEROUS_CALLS:
                findings.append({
                    "rule_id": f"dynamic-{name}",
                    "severity": "medium",
                    "message": f"Use of {name}() can execute dynamically supplied code; review its inputs.",
                    "file": path,
                    "line": node.lineno,
                })
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            dotted = f"{node.func.value.id}.{node.func.attr}"
            if dotted in REVIEW_CALLS:
                findings.append({
                    "rule_id": "unsafe-deserialization" if dotted != "subprocess.Popen" else "subprocess-review",
                    "severity": "medium",
                    "message": f"Use of {dotted}() requires careful validation of inputs and options.",
                    "file": path,
                    "line": node.lineno,
                })
    return findings


def scan_file(path: Path, relative_path: str) -> list[dict[str, Any]]:
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return [{
            "rule_id": "file-read-error",
            "severity": "low",
            "message": "File could not be read as UTF-8 and was skipped.",
            "file": relative_path,
            "line": 1,
        }]
    return scan_secrets(source, relative_path) + scan_risky_calls(source, relative_path)
