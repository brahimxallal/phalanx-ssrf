class PhalanxError(Exception):
    """Base exception for Phalanx SSRF."""


class ConfigurationError(PhalanxError):
    """Invalid runtime configuration."""


class EngineLifecycleError(PhalanxError):
    """Engine used before entering its async context."""


class RequestParsingError(PhalanxError):
    """Failed to parse raw HTTP request."""


class InjectionPointNotFound(PhalanxError):
    """Placeholder not found in request."""


class NetworkError(PhalanxError):
    """Network connectivity issue."""


class RedirectServerError(PhalanxError):
    """Redirect server could not be started."""


class ModuleExecutionError(PhalanxError):
    """A module raised an error during execution."""
