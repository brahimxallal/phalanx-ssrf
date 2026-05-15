from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

Severity = Literal["info", "low", "medium", "high", "critical"]
ReportFormat = Literal["json", "markdown"]


@dataclass(slots=True)
class Finding:
    module: str
    title: str
    severity: Severity = "info"
    target: str | None = None
    template: str | None = None
    status_code: int | None = None
    elapsed_ms: float | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def redact_secret(value: str, visible_prefix: int = 4) -> dict[str, str | int]:
    """Return a safe fingerprint for sensitive material without storing the secret."""
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
    return {
        "preview": f"{value[:visible_prefix]}..." if value else "",
        "sha256": digest,
        "length": len(value),
    }


def render_report(findings: list[Finding], report_format: ReportFormat) -> str:
    if report_format == "json":
        return json.dumps([finding.to_dict() for finding in findings], indent=2)

    lines = ["# Phalanx SSRF Report", ""]
    lines.append(f"Generated: {datetime.now(UTC).isoformat()}")
    lines.append(f"Findings: {len(findings)}")
    lines.append("")

    if not findings:
        lines.append("No findings recorded.")
        lines.append("")
        return "\n".join(lines)

    for index, finding in enumerate(findings, start=1):
        lines.append(f"## {index}. {finding.title}")
        lines.append("")
        lines.append(f"- Severity: {finding.severity}")
        lines.append(f"- Module: {finding.module}")
        if finding.template:
            lines.append(f"- Template: {finding.template}")
        if finding.target:
            lines.append(f"- Target: `{finding.target}`")
        if finding.status_code is not None:
            lines.append(f"- Status: {finding.status_code}")
        if finding.elapsed_ms is not None:
            lines.append(f"- Elapsed: {finding.elapsed_ms:.1f} ms")
        if finding.evidence:
            lines.append("- Evidence:")
            for key, value in finding.evidence.items():
                lines.append(f"  - {key}: `{value}`")
        lines.append("")

    return "\n".join(lines)


def write_report(findings: list[Finding], path: Path, report_format: ReportFormat) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_report(findings, report_format), encoding="utf-8")
