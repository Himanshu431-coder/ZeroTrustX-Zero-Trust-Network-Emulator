"""Credential selection for the ZeroTrustX PEP."""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from app.security.errors import MissingCredential


BEARER = "bearer"
SESSION = "session"

_B64TOKEN = re.compile(r"[A-Za-z0-9\-._~+/]+=*")


@dataclass(frozen=True)
class CredentialChoice:
    """Credential selected for a request."""

    mechanism: str
    value: str = field(repr=False)


def select_credential(
    authorization_values: Sequence[str],
    session_cookie: str | None,
) -> CredentialChoice:
    """Select one credential without fallback after failure."""
    if len(authorization_values) > 1:
        raise MissingCredential()

    if len(authorization_values) == 1:
        token = _bearer_token(authorization_values[0])

        if token is None:
            raise MissingCredential()

        return CredentialChoice(mechanism=BEARER, value=token)

    if session_cookie:
        return CredentialChoice(mechanism=SESSION, value=session_cookie)

    raise MissingCredential()


def _bearer_token(header_value: str) -> str | None:
    """Extract a syntactically valid Bearer token."""
    value = header_value.strip(" \t")
    scheme, separator, rest = value.partition(" ")

    if not separator or scheme.lower() != "bearer":
        return None

    token = rest.lstrip(" ")

    if not _B64TOKEN.fullmatch(token):
        return None

    return token