from __future__ import annotations

from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ModuleConfig(BaseModel):
    name: str
    enabled: bool = True
    options: dict[str, Any] = Field(default_factory=dict)


class TargetEndpoint(BaseModel):
    url: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    injection_placeholder: str = "SSRF"
    injection_type: Literal["url", "body_json", "form"] = "url"
    # If JSON body, the placeholder is inside the JSON value
    json_body_template: dict[str, Any] | None = None

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        if "://" not in v:
            raise ValueError("URL must be absolute, containing scheme")
        return v


class ScanConfig(BaseModel):
    request_templates: dict[str, TargetEndpoint] = Field(
        default_factory=dict, description="Named request templates with injection points"
    )
    modules: list[ModuleConfig] = Field(
        default_factory=lambda: [
            ModuleConfig(name="port_scan", options={"ports": "80,443,8080,3000,8000"}),
            ModuleConfig(name="file_read", options={"paths": ["/.env", "/.git/config"]}),
            ModuleConfig(name="metadata"),
        ]
    )
    concurrency: int = Field(10, ge=1, le=200)
    timeout: float = Field(10.0, ge=1.0, le=60.0)
    user_agent: str = "Phalanx-SSRF/1.0"
    allowed_target_hosts: list[str] = Field(
        default_factory=list,
        description="Optional allowlist for configured request-template hostnames",
    )
    use_redirect_server: bool = True
    redirect_server_port: int = Field(0, description="0 = random available port")
    redirect_public_base: str | None = Field(
        None,
        description="Externally reachable base URL for the redirect server",
    )
    use_ngrok: bool = False
    ngrok_auth_token: str | None = None
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    blind_mode: bool = Field(
        False, description="Force blind SSRF mode (no response body reflection)"
    )

    @model_validator(mode="after")
    def validate_scope(self) -> ScanConfig:
        if not self.allowed_target_hosts:
            return self

        allowed = set(self.allowed_target_hosts)
        for name, template in self.request_templates.items():
            host = urlsplit(template.url).hostname
            if host not in allowed:
                raise ValueError(
                    f"request template '{name}' host '{host}' is outside allowed_target_hosts"
                )
        return self


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PHALANX_", env_nested_delimiter="__")
    scan: ScanConfig = Field(default_factory=lambda: ScanConfig())


def load_config(path: Path) -> ScanConfig:
    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return ScanConfig.model_validate(raw)
