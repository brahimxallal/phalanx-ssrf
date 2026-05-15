from __future__ import annotations

from phalanx.core.payload import PayloadBuilder


def test_redirect_payload_quotes_internal_target() -> None:
    payload = PayloadBuilder.redirect_via_server(
        "https://redirect.example",
        "http://127.0.0.1:8080/admin?x=1&y=2",
    )

    assert payload == (
        "https://redirect.example/redirect?to="
        "http%3A%2F%2F127.0.0.1%3A8080%2Fadmin%3Fx%3D1%26y%3D2"
    )


def test_metadata_helpers_return_known_cloud_endpoints() -> None:
    assert PayloadBuilder.aws_metadata_endpoint().startswith("http://169.254.169.254")
    assert "metadata.google.internal" in PayloadBuilder.gcp_metadata_endpoint()
    assert PayloadBuilder.azure_metadata_endpoint().startswith("http://169.254.169.254")
