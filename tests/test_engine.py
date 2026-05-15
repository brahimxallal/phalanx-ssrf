from __future__ import annotations

import asyncio

import pytest

from phalanx.config import ScanConfig
from phalanx.core.engine import SSRFEngine
from phalanx.core.exceptions import ConfigurationError, EngineLifecycleError, ModuleExecutionError
from phalanx.core.request_template import RequestTemplate
from phalanx.modules.base import BaseModule


class RecordingModule(BaseModule):
    name = "recording"

    def __init__(self) -> None:
        super().__init__({})
        self.calls = 0

    async def execute(self, template: RequestTemplate) -> None:
        self.calls += 1
        self.record_finding(
            title="Recorded test finding",
            severity="info",
            target="http://127.0.0.1/",
            template=template,
        )


class StrictFailingModule(BaseModule):
    name = "strict_failing"
    continue_on_error = False

    async def execute(self, template: RequestTemplate) -> None:
        raise RuntimeError("boom")


class LenientFailingModule(BaseModule):
    name = "lenient_failing"

    async def execute(self, template: RequestTemplate) -> None:
        raise RuntimeError("ignored")


def make_template() -> RequestTemplate:
    return RequestTemplate(
        url="https://target.example/preview",
        body="article_url=SSRF",
        injection_type="form",
        name="lab_preview",
    )


def test_engine_runs_registered_modules_for_templates() -> None:
    async def scenario() -> tuple[RecordingModule, int]:
        engine = SSRFEngine(ScanConfig(use_redirect_server=False))
        module = RecordingModule()
        engine.register_module(module)
        async with engine:
            findings = await engine.run({"lab_preview": make_template()})
        return module, len(findings)

    module, finding_count = asyncio.run(scenario())

    assert module.calls == 1
    assert finding_count == 1


def test_engine_module_filter_selects_named_modules() -> None:
    async def scenario() -> tuple[int, int]:
        engine = SSRFEngine(ScanConfig(use_redirect_server=False))
        selected = RecordingModule()
        skipped = RecordingModule()
        skipped.name = "skipped"
        engine.register_module(selected)
        engine.register_module(skipped)
        async with engine:
            await engine.run({"lab_preview": make_template()}, module_names=["recording"])
        return selected.calls, skipped.calls

    selected_calls, skipped_calls = asyncio.run(scenario())

    assert selected_calls == 1
    assert skipped_calls == 0


def test_engine_run_requires_context_manager() -> None:
    engine = SSRFEngine(ScanConfig(use_redirect_server=False))

    with pytest.raises(EngineLifecycleError):
        asyncio.run(engine.run({"lab_preview": make_template()}))


def test_engine_strict_module_failure_is_reported() -> None:
    async def scenario() -> None:
        engine = SSRFEngine(ScanConfig(use_redirect_server=False))
        engine.register_module(StrictFailingModule({}))
        async with engine:
            await engine.run({"lab_preview": make_template()})

    with pytest.raises(ModuleExecutionError):
        asyncio.run(scenario())


def test_engine_lenient_module_failure_is_swallowed() -> None:
    async def scenario() -> None:
        engine = SSRFEngine(ScanConfig(use_redirect_server=False))
        engine.register_module(LenientFailingModule({}))
        async with engine:
            await engine.run({"lab_preview": make_template()})

    asyncio.run(scenario())


def test_ngrok_requires_token_before_starting_redirect_server() -> None:
    async def scenario() -> None:
        engine = SSRFEngine(ScanConfig(use_ngrok=True, ngrok_auth_token=None))
        async with engine:
            pass

    with pytest.raises(ConfigurationError):
        asyncio.run(scenario())
