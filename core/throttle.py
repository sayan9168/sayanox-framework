"""
Sayanox Framework - Rate Limiting & Throttling
Prevents IP bans and accidental overload by enforcing strict delays between active requests.
"""

from __future__ import annotations

import threading
import time
from typing import Callable, Optional, TypeVar

F = TypeVar("F", bound=Callable[..., object])


class RateLimiter:
    """
    Thread-safe minimum-interval rate limiter for active scanning requests.
    Enforces a configurable delay between consecutive active operations.
    """

    def __init__(self, min_delay: float = 1.0, max_per_minute: Optional[int] = None) -> None:
        if min_delay < 0:
            raise ValueError("min_delay must be non-negative.")
        if max_per_minute is not None and max_per_minute <= 0:
            raise ValueError("max_per_minute must be positive when specified.")
        self.min_delay = float(min_delay)
        self.max_per_minute = max_per_minute
        self._lock = threading.Lock()
        self._last_call: float = 0.0
        self._timestamps: list[float] = []

    def wait(self, sleep_fn: Callable[[float], None] = time.sleep) -> float:
        """
        Block until the next active request is permitted under the rate limit.
        Returns the number of seconds actually waited.
        """
        waited = 0.0
        while True:
            with self._lock:
                now = time.monotonic()
                delay_needed = 0.0

                if self._last_call > 0.0:
                    elapsed = now - self._last_call
                    if elapsed < self.min_delay:
                        delay_needed = max(delay_needed, self.min_delay - elapsed)

                if self.max_per_minute is not None:
                    cutoff = now - 60.0
                    self._timestamps = [t for t in self._timestamps if t > cutoff]
                    if len(self._timestamps) >= self.max_per_minute:
                        oldest = self._timestamps[0]
                        delay_needed = max(delay_needed, 60.0 - (now - oldest))

                if delay_needed <= 0.0:
                    self._last_call = now
                    if self.max_per_minute is not None:
                        self._timestamps.append(now)
                    return waited

            sleep_fn(delay_needed)
            waited += delay_needed

    def acquire(self, sleep_fn: Callable[[float], None] = time.sleep) -> float:
        """Alias for wait() to support token-bucket / rate-limiter conventions."""
        return self.wait(sleep_fn=sleep_fn)


# Default conservative active-scan rate limiter (prevents IP bans)
DEFAULT_ACTIVE_RATE_LIMITER = RateLimiter(min_delay=1.0, max_per_minute=60)


def throttled(limiter: Optional[RateLimiter] = None, min_delay: Optional[float] = None) -> Callable[[F], F]:
    """Decorator that enforces rate limiting before calling an active scan/request function."""
    active_limiter = limiter if limiter is not None else RateLimiter(
        min_delay=min_delay if min_delay is not None else 1.0
    )

    def decorator(func: F) -> F:
        def wrapper(*args: object, **kwargs: object) -> object:
            active_limiter.wait()
            return func(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator
