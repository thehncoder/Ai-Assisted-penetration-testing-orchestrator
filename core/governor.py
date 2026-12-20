"""
Target Noise Governor & Request Budget Controller.
Provides explicit per-scan request caps and optional RPS pacing ("autonomy with brakes")
so intensive closed-loop scanning stays disciplined and respects target limits.
"""

import asyncio
import time
from typing import Any, Dict, Optional


class RequestGovernor:
    """Thread/async-safe request counter, budget cap, and optional rate limiter."""

    def __init__(
        self,
        max_requests: Optional[int] = None,
        requests_per_second: Optional[float] = None,
    ):
        self.max_requests = max_requests if (max_requests is None or max_requests > 0) else 1
        self.requests_per_second = requests_per_second if (requests_per_second and requests_per_second > 0) else None
        self.requests_sent: int = 0
        self.requests_blocked_by_budget: int = 0
        self._lock = asyncio.Lock()
        self._last_ts: float = 0.0

    async def acquire(self) -> bool:
        """
        Attempts to reserve a single request slot.
        Returns True if permitted, False if the request budget has been exhausted.
        """
        async with self._lock:
            if self.max_requests is not None and self.requests_sent >= self.max_requests:
                self.requests_blocked_by_budget += 1
                return False

            if self.requests_per_second is not None:
                min_interval = 1.0 / self.requests_per_second
                now = time.monotonic()
                elapsed = now - self._last_ts
                if elapsed < min_interval:
                    await asyncio.sleep(min_interval - elapsed)
                self._last_ts = time.monotonic()

            self.requests_sent += 1
            return True

    def summary(self) -> Dict[str, Any]:
        return {
            "requests_sent": self.requests_sent,
            "max_requests_budget": self.max_requests,
            "requests_blocked_by_budget": self.requests_blocked_by_budget,
            "requests_per_second": self.requests_per_second,
            "budget_exhausted": bool(
                self.max_requests is not None and self.requests_sent >= self.max_requests
            ),
        }
