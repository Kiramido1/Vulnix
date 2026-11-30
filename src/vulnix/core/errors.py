"""Structured exception hierarchy."""


class VulnixError(Exception):
    """Base class for all expected, user-reportable errors."""


class ConfigError(VulnixError):
    pass


class ScopeError(VulnixError):
    """Target is outside the authorized scope or blocked by a network-safety control."""


class NetworkDisabledError(VulnixError):
    """A network operation was attempted while --no-network is active."""


class ScannerError(VulnixError):
    """A scanner could not run; the orchestrator records it and continues."""


class ParseError(VulnixError):
    """Malformed input file; carries the path for reporting."""

    def __init__(self, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = path


class IntelError(VulnixError):
    """Intelligence source failure (network, rate limit, malformed payload)."""


class RateLimitedError(IntelError):
    def __init__(self, source: str, retry_after: float | None = None) -> None:
        super().__init__(f"{source}: rate limited" + (f" (retry after {retry_after:.0f}s)" if retry_after else ""))
        self.retry_after = retry_after
