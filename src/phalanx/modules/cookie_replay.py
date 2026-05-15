from __future__ import annotations

from ..core.request_template import RequestTemplate
from ..utils.logging import logger
from .base import BaseModule


class CookieReplayModule(BaseModule):
    name = "cookie_replay"

    async def execute(self, template: RequestTemplate) -> None:
        cookies = self.options.get("cookies", {})
        paths = self.options.get("paths", ["/admin/", "/gestion/", "/phpmyadmin/"])

        for path in paths:
            target = f"http://127.0.0.1{path}"
            payload = self.build_payload(target)

            # Build a custom request that includes the cookies
            kwargs = template.inject_payload(payload)
            kwargs["cookies"].update(cookies)
            try:
                response = await self.require_engine().send_request(kwargs)
                if response.status_code == 200 and "login" not in response.text.lower():
                    logger.warning("cookie_replay_success", path=path, cookies=list(cookies.keys()))
                    self.record_finding(
                        title="Cookie replay reached protected path",
                        severity="medium",
                        target=target,
                        template=template,
                        evidence={"path": path, "cookies": list(cookies.keys())},
                        response=response,
                    )
            except Exception as e:
                logger.debug("cookie_replay_failed", path=path, error=str(e))
