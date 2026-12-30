"""Single-worker, browser-bound login transactions."""

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from .pkce import generate_code_challenge, generate_code_verifier

LOGIN_TRANSACTION_TTL_SECONDS = 120


class LoginTransactionError(Exception):
    """Expose a generic message and a separate diagnostic for the caller."""

    def __init__(self, detail: str) -> None:
        super().__init__("login transaction invalid")
        self.detail = detail


@dataclass(frozen=True, repr=False)
class LoginTransaction:
    state: str
    nonce: str
    code_verifier: str
    correlation_hash: str
    expires_at: float


@dataclass(frozen=True, repr=False)
class LoginStart:
    state: str
    nonce: str
    code_challenge: str
    correlation_cookie: str


def _missing(value: object) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _cookie_hash(value: object) -> str | None:
    if not isinstance(value, str) or not value.isascii() or not value.strip():
        return None
    return hashlib.sha256(value.encode("ascii")).hexdigest()


class LoginTransactionStore:
    """Pending logins indexed only by the SHA-256 hash of the browser cookie."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._pending: dict[str, LoginTransaction] = {}

    def start(self, *, previous_cookie: str | None = None) -> LoginStart:
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        cookie = secrets.token_urlsafe(32)
        verifier = generate_code_verifier()
        challenge = generate_code_challenge(verifier)
        key = _cookie_hash(cookie)
        previous = _cookie_hash(previous_cookie)

        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            # Check before superseding so a collision preserves both live logins.
            if key is None or key in self._pending:
                raise RuntimeError("login transaction could not be created")
            transaction = LoginTransaction(
                state, nonce, verifier, key, now + LOGIN_TRANSACTION_TTL_SECONDS
            )
            if previous is not None:
                self._pending.pop(previous, None)
            self._pending[key] = transaction
        return LoginStart(state, nonce, challenge, cookie)

    def consume(self, *, correlation_cookie: str | None, state: str | None) -> LoginTransaction:
        if _missing(correlation_cookie):
            raise LoginTransactionError("correlation_missing")
        key = _cookie_hash(correlation_cookie)
        if key is None:
            raise LoginTransactionError("correlation_invalid")

        with self._lock:
            now = self._clock()
            transaction = self._pending.get(key)
            if transaction is None or not hmac.compare_digest(key, transaction.correlation_hash):
                self._purge_expired(now)
                raise LoginTransactionError("correlation_invalid")
            # Even an expired callback or a bad state consumes the matching login.
            del self._pending[key]
            self._purge_expired(now)

        if now >= transaction.expires_at:
            raise LoginTransactionError("transaction_expired")
        if _missing(state):
            raise LoginTransactionError("state_missing")
        if (
            not isinstance(state, str)
            or not state.isascii()
            or not hmac.compare_digest(state, transaction.state)
        ):
            raise LoginTransactionError("state_mismatch")
        return transaction

    def _purge_expired(self, now: float) -> None:
        """Called with the store lock held."""
        expired = [key for key, tx in self._pending.items() if now >= tx.expires_at]
        for key in expired:
            del self._pending[key]
