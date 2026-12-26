"""Resilience helpers for platform plugins: retry with backoff, rate limiting, pagination."""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import AsyncIterator, Awaitable, Callable


class RetryError(RuntimeError):
    """Raised when an operation exhausts all configured retry attempts."""

    def __init__(self, attempts: int, last_error: BaseException) -> None:
        super().__init__(f"Operation failed after {attempts} attempts: {last_error}")
        self.attempts = attempts
        self.last_error = last_error


async def retry_async[T](
    operation: Callable[[], Awaitable[T]],
    *,
    max_attempts: int = 3,
    base_delay_seconds: float = 0.25,
    max_delay_seconds: float = 10.0,
    jitter_ratio: float = 0.2,
    retry_on: tuple[type[BaseException], ...] = (Exception,),
    sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> T:
    """Execute an async callable with exponential backoff and bounded jitter."""
    if max_attempts < 1:
        raise ValueError("max_attempts must be >= 1")

    last_error: BaseException | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            return await operation()
        except retry_on as exc:
            last_error = exc
            if attempt >= max_attempts:
                break
            delay = min(max_delay_seconds, base_delay_seconds * (2 ** (attempt - 1)))
            if jitter_ratio > 0:
                jitter = random.uniform(-jitter_ratio, jitter_ratio) * delay  # noqa: S311
                delay = max(0.0, delay + jitter)
            await sleep_fn(delay)

    assert last_error is not None
    raise RetryError(max_attempts, last_error) from last_error


class AsyncRateLimiter:
    """Simple async token-bucket rate limiter (requests per second)."""

    def __init__(
        self,
        rate_per_second: float,
        burst: int = 1,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be > 0")
        if burst < 1:
            raise ValueError("burst must be >= 1")
        self._rate = rate_per_second
        self._capacity = float(burst)
        self._tokens = float(burst)
        self._clock = clock
        self._sleep = sleep_fn
        self._updated = clock()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until one request token is available."""
        async with self._lock:
            while True:
                now = self._clock()
                elapsed = max(0.0, now - self._updated)
                self._updated = now
                self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait_seconds = (1.0 - self._tokens) / self._rate
                await self._sleep(wait_seconds)


async def paginate_cursor[T](
    fetch_page: Callable[[str | None], Awaitable[tuple[list[T], str | None]]],
    *,
    max_pages: int = 100,
    rate_limiter: AsyncRateLimiter | None = None,
) -> AsyncIterator[T]:
    """Iterate cursor-paginated API pages safely with a hard max_pages guard."""
    cursor: str | None = None
    seen_cursors: set[str] = set()

    for _ in range(max_pages):
        if rate_limiter is not None:
            await rate_limiter.acquire()
        items, next_cursor = await fetch_page(cursor)
        for item in items:
            yield item
        if not next_cursor:
            return
        if next_cursor in seen_cursors:
            raise RuntimeError(f"Pagination cursor loop detected: {next_cursor!r}")
        seen_cursors.add(next_cursor)
        cursor = next_cursor

    raise RuntimeError(f"Exceeded max_pages limit ({max_pages})")
