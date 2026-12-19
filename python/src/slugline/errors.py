from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _rebuild_exception(
    cls: type[SluglineError],
    message: str,
    state: dict[str, Any],
) -> SluglineError:
    obj = BaseException.__new__(cls, message)
    BaseException.__init__(obj, message)
    obj.__dict__.update(state)
    return obj


class SluglineError(Exception):
    code: str

    def __init__(self, message: str, *, code: str = "unknown") -> None:
        super().__init__(message)
        self.code = code

    def __reduce__(self) -> tuple[Any, ...]:
        return (_rebuild_exception, (type(self), str(self), dict(self.__dict__)))


class InvalidArgumentError(SluglineError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="invalid_argument")


class ResumeRejectedError(SluglineError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="resume_rejected")


class OffsetOutOfBoundsError(SluglineError):
    path: Path | None
    offset: int
    length: int

    def __init__(
        self,
        message: str,
        *,
        path: Path | None,
        offset: int,
        length: int,
    ) -> None:
        super().__init__(message, code="offset_out_of_bounds")
        self.path = path
        self.offset = offset
        self.length = length


class IoError(SluglineError):
    path: Path | None
    kind: str
    errno: int | None

    def __init__(
        self,
        message: str,
        *,
        path: Path | None,
        kind: str = "other",
        errno: int | None = None,
    ) -> None:
        super().__init__(message, code="io")
        self.path = path
        self.kind = kind
        self.errno = errno


class JsonError(SluglineError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="json")


class TimeError(SluglineError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="time")


class SqliteError(SluglineError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="sqlite")


def from_native_error(exc: Exception) -> SluglineError:
    args = exc.args
    if len(args) != 3 or not all(isinstance(item, str) for item in args):
        return SluglineError(str(exc))
    code, message, details_raw = args
    details: dict[str, Any] = {}
    try:
        parsed = json.loads(details_raw)
        if isinstance(parsed, dict):
            details = parsed
    except json.JSONDecodeError:
        pass
    raw_path = details.get("path")
    path = Path(raw_path) if isinstance(raw_path, str) and raw_path else None
    if code == "invalid_argument":
        return InvalidArgumentError(message)
    if code == "resume_rejected":
        return ResumeRejectedError(message)
    if code == "offset_out_of_bounds":
        return OffsetOutOfBoundsError(
            message,
            path=path,
            offset=int(details.get("offset", 0)),
            length=int(details.get("length", 0)),
        )
    if code == "io":
        raw_errno = details.get("errno")
        errno = (
            int(raw_errno)
            if isinstance(raw_errno, int) and not isinstance(raw_errno, bool)
            else None
        )
        return IoError(
            message,
            path=path,
            kind=str(details.get("kind", "other")),
            errno=errno,
        )
    if code == "json":
        return JsonError(message)
    if code == "time":
        return TimeError(message)
    if code == "sqlite":
        return SqliteError(message)
    return SluglineError(message, code=code)
