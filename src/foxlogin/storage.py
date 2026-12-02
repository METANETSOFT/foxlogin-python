"""Where the session (refresh token and user) is kept between process runs."""

from __future__ import annotations

import threading
from typing import Dict, Optional, Protocol, runtime_checkable


@runtime_checkable
class SessionStorage(Protocol):
    """Storage used by the sync :class:`~foxlogin.client.FoxLogin`."""

    def get(self, key: str) -> Optional[str]: ...

    def set(self, key: str, value: str) -> None: ...

    def remove(self, key: str) -> None: ...


@runtime_checkable
class AsyncSessionStorage(Protocol):
    """Storage used by :class:`~foxlogin.async_client.AsyncFoxLogin`."""

    async def get(self, key: str) -> Optional[str]: ...

    async def set(self, key: str, value: str) -> None: ...

    async def remove(self, key: str) -> None: ...


class MemoryStorage:
    """Keeps the session in memory only: gone when the process exits.

    The safe default — nothing is written to disk.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: Dict[str, str] = {}

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            return self._data.get(key)

    def set(self, key: str, value: str) -> None:
        with self._lock:
            self._data[key] = value

    def remove(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)


class AsyncMemoryStorage:
    """Async counterpart of :class:`MemoryStorage`."""

    def __init__(self) -> None:
        self._data: Dict[str, str] = {}

    async def get(self, key: str) -> Optional[str]:
        return self._data.get(key)

    async def set(self, key: str, value: str) -> None:
        self._data[key] = value

    async def remove(self, key: str) -> None:
        self._data.pop(key, None)


def memory_storage() -> SessionStorage:
    return MemoryStorage()


def async_memory_storage() -> AsyncSessionStorage:
    return AsyncMemoryStorage()
