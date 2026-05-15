from __future__ import annotations

import pytest

from phalanx.core.exceptions import InjectionPointNotFound, RequestParsingError
from phalanx.core.request_template import RequestTemplate


def test_form_template_injects_payload_into_body() -> None:
    template = RequestTemplate(
        url="https://target.example/preview",
        method="POST",
        body="article_url=SSRF",
        injection_type="form",
    )

    kwargs = template.inject_payload("http://127.0.0.1/admin")

    assert kwargs["method"] == "POST"
    assert kwargs["url"] == "https://target.example/preview"
    assert kwargs["data"] == "article_url=http://127.0.0.1/admin"
    assert kwargs["headers"]["Content-Type"] == "application/x-www-form-urlencoded"


def test_raw_request_parses_host_headers_cookies_and_body() -> None:
    raw = "\r\n".join(
        [
            "POST /preview HTTP/1.1",
            "Host: target.example",
            "Cookie: session=abc; theme=dark",
            "Content-Type: application/x-www-form-urlencoded",
            "",
            " article_url=SSRF \n",
        ]
    )

    template = RequestTemplate(raw=raw, injection_type="form")

    assert template.url == "https://target.example/preview"
    assert template.cookies == {"session": "abc", "theme": "dark"}
    assert template.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert template.body == " article_url=SSRF \n"


def test_json_template_replaces_nested_placeholder() -> None:
    template = RequestTemplate(
        url="https://target.example/api",
        injection_type="body_json",
        json_body_template={"outer": {"urls": ["https://safe.example", "SSRF"]}},
    )

    kwargs = template.inject_payload("http://127.0.0.1:80")

    assert kwargs["json"] == {
        "outer": {"urls": ["https://safe.example", "http://127.0.0.1:80"]}
    }
    assert kwargs["url"] == "https://target.example/api"


def test_missing_placeholder_raises_clear_error() -> None:
    with pytest.raises(InjectionPointNotFound):
        RequestTemplate(
            url="https://target.example/preview",
            body="article_url=https://safe.example",
            injection_type="form",
        )


def test_duplicate_placeholder_raises_clear_error() -> None:
    with pytest.raises(InjectionPointNotFound):
        RequestTemplate(
            url="https://target.example/preview?u=SSRF&next=SSRF",
            injection_type="url",
        )


def test_malformed_absolute_url_is_rejected() -> None:
    with pytest.raises(RequestParsingError):
        RequestTemplate(url="httpnotreally://target.example/SSRF", injection_type="url")


def test_raw_relative_request_requires_host_header() -> None:
    with pytest.raises(RequestParsingError):
        RequestTemplate(raw="GET /preview HTTP/1.1", injection_type="url")
