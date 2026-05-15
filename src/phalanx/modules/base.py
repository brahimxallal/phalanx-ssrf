from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

import httpx

from ..core.payload import PayloadBuilder
from ..core.results import Severity

if TYPE_CHECKING:
    from ..core.engine import SSRFEngine
    from ..core.request_template import RequestTemplate


class BaseModule(ABC):
    """Abstract base for all exploit modules."""
    name: str
    continue_on_error: bool = True

    def __init__(self, options: dict[str, Any]):
        self.options = options
        self.engine: SSRFEngine | None = None

    def set_engine(self, engine: SSRFEngine) -> None:
        self.engine = engine

    def require_engine(self) -> SSRFEngine:
        if self.engine is None:
            raise RuntimeError("Module has not been registered with an engine")
        return self.engine

    def build_payload(self, internal_target: str) -> str:
        engine = self.require_engine()
        if engine.redirect_base:
            return PayloadBuilder.redirect_via_server(engine.redirect_base, internal_target)
        return internal_target

    def record_finding(
        self,
        *,
        title: str,
        severity: Severity = "info",
        target: str | None = None,
        template: RequestTemplate | None = None,
        evidence: dict[str, Any] | None = None,
        response: httpx.Response | None = None,
    ) -> None:
        self.require_engine().record_finding(
            module=self.name,
            title=title,
            severity=severity,
            target=target,
            template=template.name if template else None,
            evidence=evidence,
            response=response,
        )

    @abstractmethod
    async def execute(self, template: RequestTemplate) -> None:
        """
        Main entry point. The module receives a request template and should use
        self.engine.send_request() to send crafted requests.
        """
        ...

    async def send_payload(self, template: RequestTemplate, payload: str) -> httpx.Response:
        """Helper to inject a payload and send the request."""
        kwargs = template.inject_payload(payload)
        return await self.require_engine().send_request(kwargs)
