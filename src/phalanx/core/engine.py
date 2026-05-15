from __future__ import annotations

import asyncio
from collections.abc import Iterable
from typing import Any

import httpx

from ..config import ScanConfig
from ..modules.base import BaseModule
from ..utils.logging import logger, setup_logging
from ..utils.network import start_ngrok_tunnel
from .exceptions import ConfigurationError, EngineLifecycleError, ModuleExecutionError, NetworkError
from .redirect_server import RedirectServer
from .request_template import RequestTemplate
from .results import Finding, Severity


class SSRFEngine:
    """
    Core orchestration engine. Manages target endpoints, modules, concurrency,
    and the optional redirect server.
    """

    def __init__(self, config: ScanConfig):
        self.config = config
        self.client: httpx.AsyncClient | None = None
        self.redirect_server: RedirectServer | None = None
        self.redirect_base: str | None = None
        self.modules: list[BaseModule] = []
        self.findings: list[Finding] = []
        self.request_count = 0
        self.semaphore = asyncio.Semaphore(config.concurrency)
        setup_logging(config.log_level)

    async def __aenter__(self):
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.config.timeout),
            headers={"User-Agent": self.config.user_agent},
            follow_redirects=False,  # We control redirects manually for the exploit
        )
        if self._needs_redirect_server():
            await self._start_redirect_server()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.client:
            await self.client.aclose()
        if self.redirect_server:
            await self.redirect_server.stop()

    def _needs_redirect_server(self) -> bool:
        return self.config.use_redirect_server or self.config.use_ngrok

    async def _start_redirect_server(self):
        """Launch the internal redirect server and optionally expose via ngrok."""
        if self.config.use_ngrok:
            if not self.config.ngrok_auth_token:
                raise ConfigurationError("ngrok_auth_token is required when use_ngrok=true")

        self.redirect_server = RedirectServer(
            port=self.config.redirect_server_port,
            public_base=self.config.redirect_public_base,
        )
        base = await self.redirect_server.start()
        if self.config.use_ngrok:
            public_url = start_ngrok_tunnel(
                self.redirect_server._actual_port,
                self.config.ngrok_auth_token,
            )
            self.redirect_base = public_url
        else:
            self.redirect_base = base
        logger.info("redirect_server_started", base=self.redirect_base)

    def register_module(self, module: BaseModule):
        module.set_engine(self)
        self.modules.append(module)

    def enabled_module_names(self) -> list[str]:
        return [module.name for module in self.modules]

    def record_finding(
        self,
        *,
        module: str,
        title: str,
        severity: Severity = "info",
        target: str | None = None,
        template: str | None = None,
        evidence: dict[str, Any] | None = None,
        response: httpx.Response | None = None,
    ) -> Finding:
        status_code = response.status_code if response is not None else None
        elapsed_ms = None
        if response is not None:
            try:
                elapsed_ms = response.elapsed.total_seconds() * 1000
            except RuntimeError:
                elapsed_ms = None

        finding = Finding(
            module=module,
            title=title,
            severity=severity,
            target=target,
            template=template,
            status_code=status_code,
            elapsed_ms=elapsed_ms,
            evidence=evidence or {},
        )
        self.findings.append(finding)
        logger.warning(
            "finding_recorded",
            module=module,
            severity=severity,
            title=title,
            target=target,
            template=template,
        )
        return finding

    async def run(
        self,
        templates: dict[str, RequestTemplate],
        module_names: Iterable[str] | None = None,
    ) -> list[Finding]:
        """Execute all enabled modules against all templates."""
        if self.client is None:
            raise EngineLifecycleError("Use SSRFEngine with 'async with' before running scans")

        if not templates:
            logger.warning("no_request_templates")
            return self.findings

        if not self.modules:
            logger.warning("no_enabled_modules")
            return self.findings

        selected_modules = self.modules
        if module_names:
            allowed = set(module_names)
            selected_modules = [module for module in self.modules if module.name in allowed]
            missing = sorted(allowed - {module.name for module in selected_modules})
            if missing:
                logger.warning("module_filter_missing", modules=missing)

        if not selected_modules:
            logger.warning("no_modules_selected")
            return self.findings

        tasks = []
        for template in templates.values():
            for module in selected_modules:
                tasks.append(self._run_module(module, template))
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, Exception):
                raise result
        return self.findings

    async def _run_module(self, module: BaseModule, template: RequestTemplate):
        try:
            await module.execute(template)
        except Exception as e:
            logger.error("module_execution_failed", module=module.name, error=str(e))
            if not module.continue_on_error:
                raise ModuleExecutionError(f"Module {module.name} failed: {e}") from e

    async def send_request(self, request_kwargs: dict[str, Any]) -> httpx.Response:
        """Core HTTP request sender with concurrency control."""
        if self.client is None:
            raise EngineLifecycleError("Use SSRFEngine with 'async with' before sending requests")

        async with self.semaphore:
            try:
                self.request_count += 1
                response = await self.client.request(**request_kwargs)
                logger.debug(
                    "request_sent",
                    url=request_kwargs.get("url"),
                    status=response.status_code,
                )
                return response
            except httpx.RequestError as e:
                raise NetworkError(f"Request to {request_kwargs.get('url')} failed: {e}") from e
