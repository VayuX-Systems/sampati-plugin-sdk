"""Tests for secret redaction and plugin resilience helpers."""

from __future__ import annotations

import pytest

from sampati_sdk import (
    AsyncRateLimiter,
    RetryError,
    find_secret_leaks,
    paginate_cursor,
    redact_secrets,
    retry_async,
)


def test_redact_secrets_scrubs_keys_and_values() -> None:
    payload = {
        "user": "alice",
        "api_token": "super-secret-value-1234",
        "nested": {
            "note": "key was AKIAIOSFODNN7EXAMPLE and mysecret9999",
            "password": "hunter2-password",
        },
        "items": [{"authorization": "Bearer abcdefghijklmnopqrstuvwx"}],
    }
    clean = redact_secrets(payload, known_secrets=["mysecret9999"])
    assert clean["api_token"] == "[REDACTED]"  # noqa: S105
    assert clean["nested"]["password"] == "[REDACTED]"  # noqa: S105
    assert "AKIAIOSFODNN7EXAMPLE" not in clean["nested"]["note"]
    assert "mysecret9999" not in clean["nested"]["note"]
    assert clean["items"][0]["authorization"] == "[REDACTED]"
    assert find_secret_leaks(clean, known_secrets=["mysecret9999"]) == []


def test_find_secret_leaks_detects_sensitive_fields() -> None:
    leaks = find_secret_leaks({"client_secret": "exposed-val", "ok": "hello"}, known_secrets=())
    assert len(leaks) == 1
    assert "client_secret" in leaks[0]


async def test_retry_async_succeeds_after_transient_errors() -> None:
    attempts = 0
    sleeps: list[float] = []

    async def flaky() -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise TimeoutError("transient")
        return "ok"

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    result = await retry_async(
        flaky, max_attempts=3, base_delay_seconds=0.1, jitter_ratio=0.0, sleep_fn=fake_sleep
    )
    assert result == "ok"
    assert attempts == 3
    assert sleeps == [0.1, 0.2]


async def test_retry_async_raises_after_exhaustion() -> None:
    async def always_fail() -> None:
        raise RuntimeError("boom")

    async def fake_sleep(_: float) -> None:
        return None

    with pytest.raises(RetryError) as exc_info:
        await retry_async(always_fail, max_attempts=2, sleep_fn=fake_sleep)
    assert exc_info.value.attempts == 2


async def test_paginate_cursor_and_loop_detection() -> None:
    pages = {
        None: ([1, 2], "p2"),
        "p2": ([3], None),
    }

    async def fetch(cursor: str | None) -> tuple[list[int], str | None]:
        return pages[cursor]

    limiter = AsyncRateLimiter(rate_per_second=100.0, burst=2)
    items = [x async for x in paginate_cursor(fetch, rate_limiter=limiter)]
    assert items == [1, 2, 3]

    async def loop_fetch(_: str | None) -> tuple[list[int], str | None]:
        return ([1], "same")

    with pytest.raises(RuntimeError, match="loop"):
        _ = [x async for x in paginate_cursor(loop_fetch)]
