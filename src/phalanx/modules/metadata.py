from __future__ import annotations

from ..core.payload import PayloadBuilder
from ..core.request_template import RequestTemplate
from ..utils.logging import logger
from .base import BaseModule


class MetadataModule(BaseModule):
    name = "metadata"

    async def execute(self, template: RequestTemplate) -> None:
        endpoints = [
            PayloadBuilder.aws_metadata_endpoint(),
            PayloadBuilder.gcp_metadata_endpoint(),
            PayloadBuilder.azure_metadata_endpoint(),
        ]
        for url in endpoints:
            payload = self.build_payload(url)
            try:
                response = await self.send_payload(template, payload)
                if response.status_code == 200 and len(response.text) > 10:
                    logger.warning("metadata_extracted", url=url, data=response.text[:500])
                    self.record_finding(
                        title="Cloud metadata endpoint returned data",
                        severity="critical",
                        target=url,
                        template=template,
                        evidence={"preview": response.text[:200]},
                        response=response,
                    )
            except Exception as e:
                logger.debug("metadata_failed", url=url, error=str(e))
