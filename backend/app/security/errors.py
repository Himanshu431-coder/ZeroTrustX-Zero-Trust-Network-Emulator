"""Contract-specific errors raised by app.security."""


class SecurityError(Exception):
    """Base exception carrying a fixed contract outcome."""

    status: int
    stage: str
    reason: str

    def __init__(self) -> None:
        super().__init__(f"{self.stage}: {self.reason}")


class MissingCredential(SecurityError):
    status = 401
    stage = "token"
    reason = "missing token"


class InvalidToken(SecurityError):
    status = 401
    stage = "token"
    reason = "invalid token"


class TokenExpired(SecurityError):
    status = 401
    stage = "token"
    reason = "token expired"


class SessionNotActive(SecurityError):
    status = 401
    stage = "revocation"
    reason = "session not active"


class IdentityUnavailable(SecurityError):
    status = 503
    stage = "unavailable"
    reason = "identity service unavailable"