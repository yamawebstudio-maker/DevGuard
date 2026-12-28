"""Human-readable and JSON report helpers."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def severity_counts(result: dict[str, Any]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in result.get("findings", []):
        severity = finding.get("severity", "low")
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def render_report(result: dict[str, Any]) -> str:
    counts = severity_counts(result)
    lines = [
        f"DevGuard report — {result.get('project', 'project')}",
        "=" * 48,
        f"Python files scanned : {result.get('files_scanned', 0)}",
        f"Files skipped        : {result.get('files_skipped', 0)}",
        f"Findings             : {result.get('total_findings', 0)}",
        f"High / Medium / Low  : {counts['high']} / {counts['medium']} / {counts['low']}",
        "",
    ]
    if not result.get("findings"):
        lines.append("No findings detected.")
    else:
        for item in result["findings"]:
            lines.append(
                f"[{item.get('severity', 'low').upper()}] "
                f"{item.get('file', '?')}:{item.get('line', '?')} "
                f"{item.get('rule_id', 'unknown')}"
            )
            lines.append(f"  {item.get('message', '')}")
    lines.extend(["", "Note: DevGuard uses heuristic checks; review every finding manually."])
    return "\n".join(lines)


def write_json_report(result: dict[str, Any], destination: str | Path) -> Path:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
