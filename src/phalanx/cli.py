from __future__ import annotations

import asyncio
import platform
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from phalanx import __version__
from phalanx.config import ScanConfig, load_config
from phalanx.core.engine import SSRFEngine
from phalanx.core.exceptions import PhalanxError
from phalanx.core.payload import PayloadBuilder
from phalanx.core.request_template import RequestTemplate
from phalanx.core.results import Finding, ReportFormat, write_report
from phalanx.defaults import DEFAULT_CONFIG_YAML
from phalanx.modules.base import BaseModule
from phalanx.modules.cookie_replay import CookieReplayModule
from phalanx.modules.file_read import FileReadModule
from phalanx.modules.metadata import MetadataModule
from phalanx.modules.port_scan import PortScanModule

app = typer.Typer(
    name="phalanx",
    help="Phalanx SSRF - Advanced Server-Side Request Forgery Exploitation Framework",
    add_completion=True,
    no_args_is_help=True,
)
console = Console()
ModuleFactory = Callable[[dict[str, Any]], BaseModule]
DEFAULT_CONFIG_CANDIDATES = (
    Path("config.yaml"),
    Path.home() / ".config" / "phalanx" / "config.yaml",
    Path("/etc/phalanx/config.yaml"),
)
MODULE_MAP: dict[str, ModuleFactory] = {
    "port_scan": PortScanModule,
    "file_read": FileReadModule,
    "metadata": MetadataModule,
    "cookie_replay": CookieReplayModule,
}
MODULE_DESCRIPTIONS = {
    "port_scan": "Probe configured internal hosts and ports through the SSRF sink.",
    "file_read": "Check controlled internal paths and fingerprint exposed secrets.",
    "metadata": "Check common cloud metadata endpoints.",
    "cookie_replay": "Replay authorized cookies against configured internal paths.",
}


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"phalanx {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", help="Show version and exit", callback=_version_callback),
    ] = False,
) -> None:
    """Authorized SSRF assessment toolkit."""
    _ = version


def _build_templates(config: ScanConfig) -> dict[str, RequestTemplate]:
    templates = {}
    for name, ep in config.request_templates.items():
        try:
            templates[name] = RequestTemplate(
                url=ep.url,
                method=ep.method,
                headers=ep.headers,
                cookies=ep.cookies,
                body=ep.body,
                placeholder=ep.injection_placeholder,
                injection_type=ep.injection_type,
                json_body_template=ep.json_body_template,
                name=name,
            )
        except Exception as e:
            console.print(f"[red]Error parsing template '{name}': {e}[/red]")
            sys.exit(1)
    return templates


def _resolve_config_path(config_file: Path | None) -> Path:
    if config_file is not None:
        return config_file

    for candidate in DEFAULT_CONFIG_CANDIDATES:
        if candidate.exists():
            return candidate

    console.print(
        "[red]No config file found. Use --config or run "
        "`phalanx init --output config.yaml`.[/red]"
    )
    raise typer.Exit(1)


def _load_modules(config: ScanConfig, engine: SSRFEngine) -> None:
    for mod_cfg in config.modules:
        if mod_cfg.enabled:
            cls = MODULE_MAP.get(mod_cfg.name)
            if cls is None:
                raise ValueError(f"unknown module '{mod_cfg.name}'")
            engine.register_module(cls(mod_cfg.options))


def _validate_config_modules(config: ScanConfig) -> None:
    unknown = sorted(
        {
            module.name
            for module in config.modules
            if module.enabled and module.name not in MODULE_MAP
        }
    )
    if unknown:
        console.print(f"[red]Unknown enabled module(s): {', '.join(unknown)}[/red]")
        raise typer.Exit(1)


def _filter_templates(
    templates: dict[str, RequestTemplate],
    selected_names: list[str] | None,
) -> dict[str, RequestTemplate]:
    if not selected_names:
        return templates

    missing = sorted(set(selected_names) - set(templates))
    if missing:
        console.print(f"[red]Unknown template(s): {', '.join(missing)}[/red]")
        raise typer.Exit(1)
    return {name: templates[name] for name in selected_names}


def _validate_module_filter(config: ScanConfig, selected_names: list[str] | None) -> None:
    if not selected_names:
        return

    enabled_known = {
        module.name
        for module in config.modules
        if module.enabled and module.name in MODULE_MAP
    }
    missing = sorted(set(selected_names) - enabled_known)
    if missing:
        console.print(f"[red]Unknown or disabled module(s): {', '.join(missing)}[/red]")
        raise typer.Exit(1)


def _parse_report_format(value: str) -> ReportFormat:
    normalized = value.lower()
    if normalized == "json":
        return "json"
    if normalized == "markdown":
        return "markdown"
    console.print("[red]Report format must be 'json' or 'markdown'[/red]")
    raise typer.Exit(1)


def _print_scan_summary(findings: list[Finding], request_count: int) -> None:
    console.print(f"\nRequests sent: {request_count}")
    console.print(f"Findings recorded: {len(findings)}")

    if not findings:
        return

    table = Table(title="Findings")
    table.add_column("Severity")
    table.add_column("Module")
    table.add_column("Title")
    table.add_column("Target")

    for finding in findings:
        table.add_row(
            finding.severity,
            finding.module,
            finding.title,
            finding.target or "",
        )
    console.print(table)


@app.command("init")
def init_config(
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Destination YAML config path"),
    ] = Path("config.yaml"),
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite an existing file"),
    ] = False,
) -> None:
    """Create a starter scan configuration."""
    if output.exists() and not force:
        console.print(f"[red]Refusing to overwrite existing file: {output}[/red]")
        raise typer.Exit(1)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(DEFAULT_CONFIG_YAML, encoding="utf-8")
    console.print(f"Config written: {output}")


@app.command("validate-config")
def validate_config(
    config_file: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to YAML configuration file"),
    ] = None,
) -> None:
    """Validate a scan configuration without running modules."""
    resolved = _resolve_config_path(config_file)
    try:
        config = load_config(resolved)
        templates = _build_templates(config)
        _validate_config_modules(config)
    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[red]Invalid config: {exc}[/red]")
        raise typer.Exit(1) from exc

    console.print(
        f"Config OK: {resolved} "
        f"({len(templates)} template(s), {len(config.modules)} module config(s))"
    )


@app.command("modules")
def list_modules() -> None:
    """List built-in modules."""
    table = Table(title="Built-in Modules")
    table.add_column("Name")
    table.add_column("Description")

    for name in sorted(MODULE_MAP):
        table.add_row(name, MODULE_DESCRIPTIONS.get(name, ""))
    console.print(table)


@app.command("doctor")
def doctor() -> None:
    """Print environment diagnostics for Kali/Linux installs."""
    table = Table(title="Phalanx Doctor")
    table.add_column("Check")
    table.add_column("Value")

    table.add_row("Version", __version__)
    table.add_row("Python", sys.version.split()[0])
    table.add_row("Platform", platform.platform())
    table.add_row("Executable", sys.executable)
    table.add_row("Config search order", "\n".join(str(path) for path in DEFAULT_CONFIG_CANDIDATES))
    table.add_row("Modules", ", ".join(sorted(MODULE_MAP)))
    console.print(table)


@app.command()
def scan(
    config_file: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to YAML configuration file"),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write a structured scan report"),
    ] = None,
    report_format: Annotated[
        str,
        typer.Option("--format", help="Report format: json or markdown"),
    ] = "json",
    modules: Annotated[
        list[str] | None,
        typer.Option("--module", "-m", help="Run only the named module"),
    ] = None,
    template_names: Annotated[
        list[str] | None,
        typer.Option("--template", "-t", help="Run only the named request template"),
    ] = None,
) -> None:
    """Run a full SSRF scan based on a configuration profile."""
    report_kind = _parse_report_format(report_format)
    resolved_config = _resolve_config_path(config_file)
    try:
        config = load_config(resolved_config)
    except Exception as exc:
        console.print(f"[red]Failed to load config: {exc}[/red]")
        raise typer.Exit(1) from exc

    console.print(
        Panel.fit(
            "[bold blue]Phalanx SSRF Exploitation Framework[/bold blue]",
            border_style="blue",
        )
    )
    console.print(
        f"Loaded {len(config.request_templates)} templates and {len(config.modules)} modules."
    )
    console.print(f"Config: {resolved_config}")

    templates = _build_templates(config)
    templates = _filter_templates(templates, template_names)
    _validate_config_modules(config)
    _validate_module_filter(config, modules)

    async def _run() -> None:
        async with SSRFEngine(config) as engine:
            _load_modules(config, engine)
            findings = await engine.run(templates, module_names=modules)
            _print_scan_summary(findings, engine.request_count)
            if output:
                write_report(findings, output, report_kind)
                console.print(f"Report written: {output}")

    try:
        asyncio.run(_run())
    except PhalanxError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    except KeyboardInterrupt:
        console.print("\n[bold red]Scan interrupted by user[/bold red]")
        sys.exit(0)


@app.command()
def quick(
    url: Annotated[
        str,
        typer.Option("--url", help="Target endpoint URL with SSRF placeholder"),
    ],
    target: Annotated[
        str,
        typer.Option("--target", help="Internal URL to inject into the SSRF parameter"),
    ] = "http://127.0.0.1/",
    method: Annotated[str, typer.Option("--method")] = "POST",
    placeholder: Annotated[str, typer.Option("--placeholder")] = "SSRF",
    cookie: Annotated[str | None, typer.Option(help="Cookie header to include")] = None,
    direct: Annotated[
        bool,
        typer.Option("--direct", help="Skip redirect server, inject direct IP URL"),
    ] = False,
    timeout: Annotated[float, typer.Option("--timeout", help="Request timeout in seconds")] = 10.0,
) -> None:
    """Quick SSRF test against a single endpoint."""
    headers = {"Cookie": cookie} if cookie else {}
    try:
        template = RequestTemplate(
            url=url,
            method=method,
            headers=headers,
            placeholder=placeholder,
            injection_type="url",
        )
    except PhalanxError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc

    config = ScanConfig(
        concurrency=1,
        timeout=timeout,
        use_redirect_server=not direct,
    )

    async def _run() -> None:
        async with SSRFEngine(config) as engine:
            payload = target
            if not direct and engine.redirect_base:
                payload = PayloadBuilder.redirect_via_server(engine.redirect_base, target)
            response = await engine.send_request(template.inject_payload(payload))
            console.print(
                f"Status: {response.status_code} | Bytes: {len(response.content)}"
            )

    try:
        asyncio.run(_run())
    except PhalanxError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    except KeyboardInterrupt:
        console.print("\n[bold red]Quick test interrupted by user[/bold red]")
        sys.exit(0)


if __name__ == "__main__":
    app()
