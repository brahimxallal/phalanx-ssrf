from __future__ import annotations

import asyncio

import httpx

from ..core.request_template import RequestTemplate
from ..utils.logging import logger
from .base import BaseModule


class PortScanModule(BaseModule):
    name = "port_scan"

    async def execute(self, template: RequestTemplate) -> None:
        ports = self._parse_ports()
        hosts = self.options.get("hosts", ["127.0.0.1"])
        logger.info("starting_port_scan", hosts=hosts, ports=ports)

        tasks = []
        for host in hosts:
            for port in ports:
                tasks.append(self._probe(template, host, port))
        results = await asyncio.gather(*tasks, return_exceptions=True)

        open_ports = []
        for result in results:
            if isinstance(result, tuple):
                open_ports.append(result)
        logger.info("port_scan_complete", open_ports=open_ports)

    async def _probe(
        self,
        template: RequestTemplate,
        host: str,
        port: int,
    ) -> tuple[str, int] | None:
        target = f"http://{host}:{port}/"
        payload = self.build_payload(target)

        try:
            response = await self.send_payload(template, payload)
            # In full-response mode, we could inspect body; for blind, rely on timing/status
            if response.status_code != 500 or self._timing_suggests_open(response):
                logger.info("port_open", host=host, port=port, status=response.status_code)
                self.record_finding(
                    title="Potential internal port reachable",
                    severity="low",
                    target=target,
                    template=template,
                    evidence={"host": host, "port": port},
                    response=response,
                )
                return (host, port)
        except Exception:
            pass
        return None

    def _timing_suggests_open(self, response: httpx.Response) -> bool:
        # Heuristic: if the request took > threshold, maybe a TCP handshake succeeded
        # This is highly dependent on the app; for now simple
        return response.elapsed.total_seconds() > 2.0

    def _parse_ports(self) -> list[int]:
        raw = self.options.get("ports", "80,443,8080,3000,8000")
        ports: list[int] = []
        for part in raw.split(","):
            part = part.strip()
            if "-" in part:
                start, end = map(int, part.split("-"))
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(part))
        return ports
