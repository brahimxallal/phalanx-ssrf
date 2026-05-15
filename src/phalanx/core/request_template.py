from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .exceptions import InjectionPointNotFound, RequestParsingError


class RequestTemplate:
    """
    Parses and normalises an HTTP request (raw text or structured dict) and
    identifies injection points marked with a placeholder string.
    """

    def __init__(
        self,
        raw: str | None = None,
        url: str | None = None,
        method: str = "POST",
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        body: str | None = None,
        placeholder: str = "SSRF",
        injection_type: str = "url",
        json_body_template: dict | None = None,
        name: str | None = None,
    ):
        self.name = name
        self.placeholder = placeholder
        self.injection_type = injection_type
        self.headers = headers or {}
        self.cookies = cookies or {}
        self.body = body
        self.method = method.upper()
        self.json_body_template = json_body_template

        if raw:
            self._parse_raw(raw)
        else:
            if url is None:
                raise RequestParsingError("URL is required when not using raw request")
            if not self._is_absolute_http_url(url):
                raise RequestParsingError("URL must be an absolute HTTP(S) URL")
            self.url = url

        self._validate_placeholder()

    def _parse_raw(self, raw: str) -> None:
        """Parse a raw HTTP/1.1 request string."""
        raw = raw.replace("\r\n", "\n")
        header_part, separator, body = raw.partition("\n\n")
        self.body = body if separator else None

        lines = header_part.splitlines()
        if not lines:
            raise RequestParsingError("Empty request")

        request_line = lines[0].strip().split()
        if len(request_line) < 2:
            raise RequestParsingError("Invalid request line")
        self.method = request_line[0].upper()
        raw_url = request_line[1]
        # If the URL is relative, we need a Host header
        if self._is_absolute_http_url(raw_url):
            self.url = raw_url
        elif raw_url.startswith("/"):
            host = None
            for line in lines[1:]:
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip()
                    break
            if host is None:
                raise RequestParsingError("No Host header and URL is relative")
            self.url = f"https://{host}{raw_url}"  # Assume https for safety; configurable later
        else:
            raise RequestParsingError("Request target must be an absolute URL or origin-form path")

        # Parse headers
        for line in lines[1:]:
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            key = key.strip()
            value = value.strip()
            if key.lower() == "cookie":
                # Parse cookies
                for cookie_pair in value.split(";"):
                    if "=" in cookie_pair:
                        ck, cv = cookie_pair.split("=", 1)
                        self.cookies[ck.strip()] = cv.strip()
            else:
                self.headers[key] = value

    def _validate_placeholder(self) -> None:
        """Ensure the placeholder exists exactly once in the injection area."""
        if self.injection_type == "url":
            self._require_single_placeholder(self.url, "URL")
        elif self.injection_type == "body_json":
            count = self._count_in_json(self.json_body_template)
            if count != 1:
                raise InjectionPointNotFound(
                    "Placeholder must appear exactly once in JSON body template"
                )
        elif self.injection_type == "form":
            self._require_single_placeholder(self.body or "", "form body")
        else:
            self._require_single_placeholder(self.body or "", "raw body")

    @staticmethod
    def _is_absolute_http_url(url: str) -> bool:
        parsed = urlsplit(url)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)

    def _require_single_placeholder(self, value: str, location: str) -> None:
        count = value.count(self.placeholder)
        if count != 1:
            raise InjectionPointNotFound(
                f"Placeholder must appear exactly once in {location}; found {count}"
            )

    def _count_in_json(self, value: Any) -> int:
        if isinstance(value, str):
            return value.count(self.placeholder)
        if isinstance(value, dict):
            return sum(self._count_in_json(item) for item in value.values())
        if isinstance(value, list):
            return sum(self._count_in_json(item) for item in value)
        return 0

    def inject_payload(self, payload: str) -> dict:
        """
        Return a dictionary ready for httpx.request(**kwargs).
        Replaces the placeholder with the given payload.
        """
        kwargs: dict = {
            "method": self.method,
            "headers": self.headers.copy(),
            "cookies": self.cookies.copy(),
        }

        if self.injection_type == "url":
            kwargs["url"] = self.url.replace(self.placeholder, payload)
        elif self.injection_type == "body_json":
            import copy

            template = copy.deepcopy(self.json_body_template)
            replaced = self._replace_in_json(template, payload)
            kwargs["json"] = replaced
            kwargs["url"] = self.url
        elif self.injection_type == "form":
            kwargs["url"] = self.url
            kwargs["data"] = (self.body or "").replace(self.placeholder, payload)
            kwargs["headers"]["Content-Type"] = "application/x-www-form-urlencoded"
        else:  # raw body
            kwargs["url"] = self.url
            kwargs["data"] = self.body.replace(self.placeholder, payload) if self.body else None

        return kwargs

    def _replace_in_json(self, value: Any, payload: str) -> Any:
        if isinstance(value, str):
            return value.replace(self.placeholder, payload)
        if isinstance(value, dict):
            return {key: self._replace_in_json(item, payload) for key, item in value.items()}
        if isinstance(value, list):
            return [self._replace_in_json(item, payload) for item in value]
        return value
