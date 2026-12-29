"""Refuse overlapping measurements on one engine instance."""

from threading import Lock
from types import TracebackType


class RunGuard:
    """A non-blocking, non-reentrant guard around one engine's bandit state.

    An engine's ``attack`` reseeds the bandit that ``attack_one`` ranks and
    records, so two measurements interleaved on one instance would silently
    produce neither seeded result. Entering the guard while it is held raises
    ``RuntimeError`` instead. Deep copies and unpickled instances get a
    fresh, released guard. A shallow copy shares the guard together with the
    bandit it protects.
    """

    __slots__ = ("_lock",)

    def __init__(self) -> None:
        self._lock = Lock()

    def __reduce__(self) -> tuple[type["RunGuard"], tuple[()]]:
        return (RunGuard, ())

    def __enter__(self) -> None:
        if not self._lock.acquire(blocking=False):
            raise RuntimeError(
                "this engine is already running a measurement; use one engine instance per thread"
            )

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._lock.release()
