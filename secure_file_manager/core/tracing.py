from __future__ import annotations

import functools
import inspect
import time
from collections.abc import Callable
from typing import Any, ParamSpec, TypeVar

P = ParamSpec("P")
R = TypeVar("R")


def traced() -> Callable[[Callable[P, R]], Callable[P, R]]:
    def decorator(fn: Callable[P, R]) -> Callable[P, R]:
        if hasattr(fn, "__call__") and inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def _aw(*args: P.args, **kwargs: P.kwargs) -> Any:
                started = time.perf_counter()
                try:
                    return await fn(*args, **kwargs)  # type: ignore[misc]
                finally:
                    time.perf_counter() - started

            return _aw  # type: ignore[return-value]

        @functools.wraps(fn)
        def _sw(*args: P.args, **kwargs: P.kwargs) -> Any:
            started = time.perf_counter()
            try:
                return fn(*args, **kwargs)
            finally:
                time.perf_counter() - started

        return _sw  # type: ignore[return-value]

    return decorator

