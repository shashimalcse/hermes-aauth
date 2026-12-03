"""Agent-token cache.

Expiry is the token's own ``exp`` claim, compared with wall-clock time. aauth-go's
TokenSource compares ``now + expires_in`` on Go's monotonic clock, which stops while a
Mac sleeps; after a sleep it kept presenting a token resources rejected as expired.
time.time() is the wall clock, which is what resources check ``exp`` against.
"""

from __future__ import annotations

import threading
import time
from typing import Callable

from hermes_aauth import jose
from hermes_aauth.provider import TokenResponse

REFRESH_MARGIN = 300  # seconds: a token with less left is replaced (draft -11 §7.9.1)


class TokenCache:
    def __init__(self, fetch: Callable[[], TokenResponse], *, clock: Callable[[], float] = time.time) -> None:
        self._fetch = fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._token = ""
        self._exp = 0.0

    def get(self) -> str:
        with self._lock:
            now = self._clock()
            if self._token and now + REFRESH_MARGIN < self._exp:
                return self._token
            res = self._fetch()
            try:
                exp = float(jose.decode_unverified(res.agent_token)[1]["exp"])
            except (ValueError, KeyError):
                exp = now + res.expires_in
            self._token, self._exp = res.agent_token, exp
            return self._token

    @property
    def expires_at(self) -> float | None:
        """Expiry (epoch seconds) of the cached token, or None when none is cached. Never fetches."""
        with self._lock:
            return self._exp if self._token else None

    def invalidate(self) -> None:
        """Forget the token; the next get() refreshes (a resource said expired/revoked)."""
        with self._lock:
            self._token, self._exp = "", 0.0
