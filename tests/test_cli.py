from __future__ import annotations

import json
import re

from typer.testing import CliRunner

from phalanx.cli import app

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def plain(text: str) -> str:
    return ANSI_RE.sub("", text)


def test_cli_help_smoke() -> None:
    result = CliRunner().invoke(app, ["--help"])

    assert result.exit_code == 0
    output = plain(result.output)
    assert "scan" in output
    assert "quick" in output


def test_scan_help_smoke() -> None:
    result = CliRunner().invoke(app, ["scan", "--help"])

    assert result.exit_code == 0
    assert "YAML configuration" in plain(result.output)


def test_version_smoke() -> None:
    result = CliRunner().invoke(app, ["--version"])

    assert result.exit_code == 0
    assert "phalanx" in result.output


def test_doctor_smoke() -> None:
    result = CliRunner().invoke(app, ["doctor"])

    assert result.exit_code == 0
    assert "Phalanx Doctor" in result.output


def test_modules_smoke() -> None:
    result = CliRunner().invoke(app, ["modules"])

    assert result.exit_code == 0
    assert "port_scan" in result.output


def test_init_and_validate_default_config(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    init_result = CliRunner().invoke(app, ["init", "--output", "config.yaml"])
    validate_result = CliRunner().invoke(app, ["validate-config"])

    assert init_result.exit_code == 0
    assert validate_result.exit_code == 0
    assert "Config OK" in validate_result.output


def test_quick_requires_placeholder_in_url() -> None:
    result = CliRunner().invoke(
        app,
        ["quick", "--url", "https://target.example/preview"],
    )

    assert result.exit_code != 0
    assert "Placeholder must appear exactly once" in result.output


def test_scan_writes_empty_json_report_for_no_module_config(tmp_path) -> None:
    config = tmp_path / "scan.yaml"
    report = tmp_path / "report.json"
    config.write_text(
        "\n".join(
            [
                "request_templates:",
                "  lab:",
                "    url: 'https://target.example/preview?u=SSRF'",
                "    injection_type: url",
                "modules: []",
                "use_redirect_server: false",
            ]
        ),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        ["scan", "-c", str(config), "-o", str(report), "--format", "json"],
    )

    assert result.exit_code == 0
    assert json.loads(report.read_text(encoding="utf-8")) == []


def test_scan_rejects_unknown_template_filter(tmp_path) -> None:
    config = tmp_path / "scan.yaml"
    config.write_text(
        "\n".join(
            [
                "request_templates:",
                "  lab:",
                "    url: 'https://target.example/preview?u=SSRF'",
                "    injection_type: url",
                "modules: []",
                "use_redirect_server: false",
            ]
        ),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        ["scan", "-c", str(config), "--template", "missing"],
    )

    assert result.exit_code == 1
    assert "Unknown template" in result.output


def test_scan_rejects_unknown_module_filter(tmp_path) -> None:
    config = tmp_path / "scan.yaml"
    config.write_text(
        "\n".join(
            [
                "request_templates:",
                "  lab:",
                "    url: 'https://target.example/preview?u=SSRF'",
                "    injection_type: url",
                "modules: []",
                "use_redirect_server: false",
            ]
        ),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        ["scan", "-c", str(config), "--module", "missing"],
    )

    assert result.exit_code == 1
    assert "Unknown or disabled module" in result.output


def test_validate_config_rejects_unknown_enabled_module(tmp_path) -> None:
    config = tmp_path / "scan.yaml"
    config.write_text(
        "\n".join(
            [
                "request_templates:",
                "  lab:",
                "    url: 'https://target.example/preview?u=SSRF'",
                "    injection_type: url",
                "modules:",
                "  - name: missing",
                "    enabled: true",
                "use_redirect_server: false",
            ]
        ),
        encoding="utf-8",
    )

    result = CliRunner().invoke(app, ["validate-config", "-c", str(config)])

    assert result.exit_code == 1
    assert "Unknown enabled module" in result.output
