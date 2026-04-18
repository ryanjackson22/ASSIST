"""Retry helpers for external API calls.

Code-level retries handle transient failures (connection errors, timeouts, 5xx)
with exponential backoff + jitter. Persistent failures (rate limits, sustained
outages) escalate to the agent layer via structured "retryable" error returns.
"""
import logging
import random
import time
from typing import Callable, TypeVar

import requests

from config import config

logger = logging.getLogger(__name__)

T = TypeVar("T")

RETRYABLE_EXCEPTIONS = (requests.ConnectionError, requests.Timeout)


def _backoff_delay(attempt: int) -> float:
    """Exponential backoff with jitter, capped at retry_max_delay."""
    delay = min(config.retry_base_delay * (2 ** attempt), config.retry_max_delay)
    return delay + random.uniform(0, delay * 0.1)


def request_with_retry(http_call: Callable[..., requests.Response], *args, **kwargs) -> requests.Response:
    """Wrap a requests call (e.g. requests.get) with retry on connection errors, timeouts, and 5xx.

    Pass the bound method directly — e.g. request_with_retry(requests.get, url, ...).
    This preserves test patches against requests.get / requests.post.

    4xx responses are returned as-is — callers handle them (e.g. VT's special
    429 deferral). Final failure re-raises the underlying exception.
    """
    attempts = config.retry_max_attempts
    last_exc: Exception | None = None

    for attempt in range(attempts):
        try:
            resp = http_call(*args, **kwargs)
        except RETRYABLE_EXCEPTIONS as e:
            last_exc = e
            if attempt < attempts - 1:
                delay = _backoff_delay(attempt)
                logger.info("HTTP call failed (%s), retry %d/%d in %.2fs",
                            type(e).__name__, attempt + 1, attempts - 1, delay)
                time.sleep(delay)
                continue
            raise

        if 500 <= resp.status_code < 600 and attempt < attempts - 1:
            delay = _backoff_delay(attempt)
            logger.info("HTTP call returned %d, retry %d/%d in %.2fs",
                        resp.status_code, attempt + 1, attempts - 1, delay)
            time.sleep(delay)
            continue

        return resp

    if last_exc:
        raise last_exc
    return resp


def retry_call(func: Callable[..., T], *args, retry_on: tuple = (Exception,), **kwargs) -> T:
    """Retry an arbitrary callable on the given exception types.

    Used for non-requests calls (e.g. third-party libs without a hookable HTTP layer).
    """
    attempts = config.retry_max_attempts
    last_exc: Exception | None = None

    for attempt in range(attempts):
        try:
            return func(*args, **kwargs)
        except retry_on as e:
            last_exc = e
            if attempt < attempts - 1:
                delay = _backoff_delay(attempt)
                logger.info("%s failed (%s), retry %d/%d in %.2fs",
                            getattr(func, "__name__", repr(func)),
                            type(e).__name__, attempt + 1, attempts - 1, delay)
                time.sleep(delay)
                continue
            raise

    raise last_exc  # pragma: no cover
