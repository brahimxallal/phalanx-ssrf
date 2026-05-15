from __future__ import annotations

import json

from phalanx.core.results import Finding, redact_secret, render_report, write_report


def test_redact_secret_uses_fingerprint_not_full_value() -> None:
    secret = "super-secret-password"
    redacted = redact_secret(secret)

    assert redacted["preview"] == "supe..."
    assert redacted["length"] == len(secret)
    assert redacted["sha256"] != secret


def test_render_json_report() -> None:
    report = render_report(
        [
            Finding(
                module="metadata",
                title="Cloud metadata endpoint returned data",
                severity="critical",
                target="http://169.254.169.254/latest/meta-data/",
            )
        ],
        "json",
    )

    parsed = json.loads(report)

    assert parsed[0]["module"] == "metadata"
    assert parsed[0]["severity"] == "critical"


def test_write_markdown_report(tmp_path) -> None:
    output = tmp_path / "report.md"

    write_report([Finding(module="port_scan", title="Port open")], output, "markdown")

    assert "# Phalanx SSRF Report" in output.read_text(encoding="utf-8")
