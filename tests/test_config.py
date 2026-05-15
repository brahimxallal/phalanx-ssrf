from __future__ import annotations

import pytest
from pydantic import ValidationError

from phalanx.config import ScanConfig, TargetEndpoint


def test_allowed_target_hosts_accepts_in_scope_template() -> None:
    config = ScanConfig(
        request_templates={
            "lab": TargetEndpoint(url="https://target.example/preview?u=SSRF")
        },
        allowed_target_hosts=["target.example"],
    )

    assert config.allowed_target_hosts == ["target.example"]


def test_allowed_target_hosts_rejects_out_of_scope_template() -> None:
    with pytest.raises(ValidationError):
        ScanConfig(
            request_templates={
                "lab": TargetEndpoint(url="https://outside.example/preview?u=SSRF")
            },
            allowed_target_hosts=["target.example"],
        )
