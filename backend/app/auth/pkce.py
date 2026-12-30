"""PKCE S256 helpers for both login clients."""

import base64
import hashlib
import re
import secrets

PKCE_METHOD = "S256"
_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")


def generate_code_verifier() -> str:
    """Generate a fresh verifier from 32 random bytes."""
    return secrets.token_urlsafe(32)


def generate_code_challenge(code_verifier: str) -> str:
    """Derive the unpadded S256 challenge for an RFC 7636 verifier."""
    if not isinstance(code_verifier, str) or not _VERIFIER.fullmatch(code_verifier):
        raise ValueError("invalid PKCE code verifier")

    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
