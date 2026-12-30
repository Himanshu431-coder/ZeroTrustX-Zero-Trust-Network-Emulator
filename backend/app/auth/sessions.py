"""Single-worker BFF sessions and session-bound CSRF protection."""

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

SESSION_MAX_AGE_SECONDS = 300
_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class SessionError(Exception):
    def __init__(self) -> None:
        super().__init__("local session unavailable")


class CSRFError(Exception):
    def __init__(self) -> None:
        super().__init__("csrf validation failed")


@dataclass(frozen=True)
class BrowserSession:
    access_token: str = field(repr=False)
    expires_at: int | float
    csrf_token: str = field(repr=False)


@dataclass(frozen=True)
class SessionStart:
    session_id: str = field(repr=False)
    csrf_token: str = field(repr=False)
    max_age: int


def _key(session_id: str | None) -> str | None:
    if not isinstance(session_id, str) or not session_id.isascii() or not session_id.strip():
        return None
    return hashlib.sha256(session_id.encode("ascii")).hexdigest()


def _max_age(expires_at: int | float, now: float) -> int:
    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
        raise SessionError()
    try:
        remaining = expires_at - now
    except OverflowError:
        raise SessionError() from None
    if not 1 <= remaining <= SESSION_MAX_AGE_SECONDS:
        raise SessionError()
    return int(remaining)


class SessionStore:
    """Store access tokens server-side until their absolute expiry."""

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: dict[str, BrowserSession] = {}

    def create(self, *, access_token: str, expires_at: int | float) -> SessionStart:
        if not isinstance(access_token, str) or not access_token.strip():
            raise SessionError()
        _max_age(expires_at, self._clock())
        session_id = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        key = _key(session_id)

        with self._lock:
            # Recheck after secret generation and any wait for the lock.
            now = self._clock()
            max_age = _max_age(expires_at, now)
            self._purge_expired(now)
            if key is None or key in self._sessions:
                raise RuntimeError("session could not be created")
            self._sessions[key] = BrowserSession(access_token, expires_at, csrf_token)
        return SessionStart(session_id, csrf_token, max_age)

    def resolve(self, session_id: str | None) -> BrowserSession:
        key = _key(session_id)
        with self._lock:
            return self._lookup(key)

    def invalidate(self, session_id: str | None) -> bool:
        """Trusted internal removal. Browser logout must use logout()."""
        key = _key(session_id)
        if key is None:
            return False
        with self._lock:
            self._purge_expired(self._clock())
            return self._sessions.pop(key, None) is not None

    def logout(self, *, session_id: str | None, csrf_token: str | None) -> None:
        """Check CSRF and delete the local session in one critical section."""
        key = _key(session_id)
        if key is None:
            raise SessionError()
        with self._lock:
            validate_csrf(self._lookup(key), csrf_token)
            del self._sessions[key]

    def _lookup(self, key: str | None) -> BrowserSession:
        """Caller holds the store lock."""
        if key is None:
            raise SessionError()
        self._purge_expired(self._clock())
        session = self._sessions.get(key)
        if session is None:
            raise SessionError()
        return session

    def _purge_expired(self, now: float) -> None:
        expired = [key for key, session in self._sessions.items() if now >= session.expires_at]
        for key in expired:
            del self._sessions[key]


def requires_csrf(method: str) -> bool:
    """Identify state-changing methods for cookie-authenticated requests."""
    return isinstance(method, str) and method in _STATE_CHANGING


def validate_csrf(session: BrowserSession, supplied_token: str | None) -> None:
    """Compare tokens for an already resolved session without extending its lifetime."""
    if not isinstance(supplied_token, str) or not supplied_token.strip():
        raise CSRFError()
    try:
        matches = hmac.compare_digest(supplied_token.encode(), session.csrf_token.encode())
    except UnicodeEncodeError:
        raise CSRFError() from None
    if not matches:
        raise CSRFError()
