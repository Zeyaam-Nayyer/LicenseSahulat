"""
shield/ratelimit.py — Thread-safe, per-session sliding-window rate limiter (Level 3).

Enforces both per-minute (default 10) and per-hour (default 100) limits read from
config/.env and automatically prunes expired entries so memory stays bounded.
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from typing import Deque, Dict, Optional, Tuple

import config


def format_wait_message(wait_seconds: int) -> str:
    """Return a friendly bilingual (English + Roman Urdu) cooldown message."""
    secs = max(1, int(wait_seconds))
    return (
        f"Rate limit reached. Please wait {secs} seconds before asking again. / "
        f"Bohat zyada sawalat ho gaye hain. Baraye meharbani {secs} seconds intezar karein."
    )


class RateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by session ID."""

    def __init__(
        self,
        per_minute: Optional[int] = None,
        per_hour: Optional[int] = None,
        minute_window: int = 60,
        hour_window: int = 3600,
    ) -> None:
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = {}
        self._per_minute = per_minute
        self._per_hour = per_hour
        self.minute_window = int(minute_window)
        self.hour_window = int(hour_window)
        self._ops_since_gc = 0

    def _limits(self) -> Tuple[int, int]:
        per_min = (
            self._per_minute
            if self._per_minute is not None
            else int(getattr(config, "RATE_LIMIT_PER_MIN", 10))
        )
        per_hr = (
            self._per_hour
            if self._per_hour is not None
            else int(getattr(config, "RATE_LIMIT_PER_HOUR", 100))
        )
        return max(1, int(per_min)), max(1, int(per_hr))

    def _prune_locked(self, now: float) -> None:
        """Remove expired timestamps and empty/stale session buckets."""
        cutoff = now - self.hour_window
        stale_keys = []
        for sid, dq in self._buckets.items():
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                stale_keys.append(sid)
        for sid in stale_keys:
            del self._buckets[sid]

    def check(
        self,
        session_id: object,
        now: Optional[float] = None,
    ) -> Tuple[bool, int, str]:
        """
        Check and record a request for `session_id`.

        Returns:
            (allowed, wait_seconds, friendly_message)
        """
        try:
            sid = str(session_id or "anonymous")
            current = time.time() if now is None else float(now)
            per_min, per_hr = self._limits()

            with self._lock:
                self._ops_since_gc += 1
                if self._ops_since_gc >= 50:
                    self._prune_locked(current)
                    self._ops_since_gc = 0

                bucket = self._buckets.setdefault(sid, deque())
                hour_cutoff = current - self.hour_window
                while bucket and bucket[0] <= hour_cutoff:
                    bucket.popleft()

                if len(bucket) >= per_hr:
                    wait_hr = max(1, int(math.ceil(self.hour_window - (current - bucket[0]))))
                    return False, wait_hr, format_wait_message(wait_hr)

                min_cutoff = current - self.minute_window
                recent_min = [ts for ts in bucket if ts > min_cutoff]
                if len(recent_min) >= per_min:
                    wait_min = max(1, int(math.ceil(self.minute_window - (current - recent_min[0]))))
                    return False, wait_min, format_wait_message(wait_min)

                bucket.append(current)
                return True, 0, ""
        except Exception:
            return True, 0, ""

    def active_session_count(self, now: Optional[float] = None) -> int:
        """Prune expired entries and return the number of active sessions tracked."""
        current = time.time() if now is None else float(now)
        with self._lock:
            self._prune_locked(current)
            return len(self._buckets)

    def reset(self, session_id: Optional[str] = None) -> None:
        """Clear tracked timestamps (all sessions or a single session)."""
        with self._lock:
            if session_id is None:
                self._buckets.clear()
            else:
                self._buckets.pop(str(session_id), None)


_DEFAULT_LIMITER = RateLimiter()


def check_session_rate_limit(
    session_id: object,
    now: Optional[float] = None,
) -> Tuple[bool, int, str]:
    """Check the global thread-safe per-session rate limiter."""
    return _DEFAULT_LIMITER.check(session_id=session_id, now=now)


def reset_rate_limiter(session_id: Optional[str] = None) -> None:
    """Reset the default rate limiter (used in tests)."""
    _DEFAULT_LIMITER.reset(session_id=session_id)
