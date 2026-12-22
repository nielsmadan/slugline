from __future__ import annotations

import json
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from slugline._native import NativeRawSession, schema_version, tail_check_bytes
from slugline.errors import InvalidArgumentError

SCHEMA_VERSION: int = schema_version()
TAIL_CHECK_BYTES: int = tail_check_bytes()

_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1
_U64_MAX = (1 << 64) - 1


def _require_int(name: str, value: object, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidArgumentError(f"{name} must be an integer")
    if value < lo or value > hi:
        raise InvalidArgumentError(f"{name} out of range [{lo}, {hi}]: {value}")
    return value


class Agent(StrEnum):
    ANTIGRAVITY = "antigravity"
    CLAUDE = "claude"
    CODEX = "codex"
    CURSOR = "cursor"
    DEVIN = "devin"
    DROID = "droid"
    OPENCODE = "opencode"
    PI = "pi"

    @classmethod
    def parse(cls, value: str) -> Agent:
        if not isinstance(value, str):
            raise InvalidArgumentError("unknown agent")
        try:
            return cls(value)
        except ValueError as exc:
            raise InvalidArgumentError(f"unknown agent: {value}") from exc


class Kind(StrEnum):
    MESSAGE = "message"
    TOOL = "tool"
    META = "meta"

    @classmethod
    def parse(cls, value: str) -> Kind:
        try:
            return cls(value)
        except ValueError as exc:
            raise InvalidArgumentError(f"unknown kind: {value}") from exc


class EntryOrigin(StrEnum):
    HUMAN = "human"
    ASSISTANT = "assistant"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    SYSTEM = "system"
    COMMAND = "command"
    PEER = "peer"
    SUBAGENT = "subagent"
    UNKNOWN = "unknown"

    @classmethod
    def parse(cls, value: str | None) -> EntryOrigin:
        if value is None:
            return cls.UNKNOWN
        try:
            return cls(value)
        except ValueError:
            return cls.UNKNOWN


class Searchable(StrEnum):
    TEXT = "text"
    TOOL_RESULT = "tool_result"
    DUPLICATE = "duplicate"


class TitleOrigin(StrEnum):
    NATIVE = "native"
    DERIVED = "derived"


@dataclass(frozen=True, slots=True)
class SessionKey:
    agent: Agent
    id: str

    def __post_init__(self) -> None:
        if not isinstance(self.agent, Agent):
            object.__setattr__(self, "agent", Agent.parse(self.agent))
        if not isinstance(self.id, str) or not self.id:
            raise InvalidArgumentError("expected agent:id")

    @property
    def reference(self) -> str:
        return f"{self.agent.value}:{self.id}"

    def __str__(self) -> str:
        return self.reference

    @classmethod
    def parse(cls, reference: str) -> SessionKey:
        if not isinstance(reference, str):
            raise InvalidArgumentError("expected agent:id")
        agent_str, sep, session_id = reference.partition(":")
        if not sep or not session_id:
            raise InvalidArgumentError("expected agent:id")
        return cls(agent=Agent.parse(agent_str), id=session_id)

    def to_dict(self) -> dict[str, Any]:
        return {"agent": self.agent.value, "id": self.id}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SessionKey:
        return cls(agent=Agent.parse(str(data["agent"])), id=str(data["id"]))


@dataclass(frozen=True, slots=True)
class Roots:
    claude_projects: Path
    codex_sessions: Path
    codex_archived_sessions: Path
    codex_session_index: Path
    cursor_projects: Path
    cursor_chats: Path
    devin_sessions_db: Path
    droid_sessions: Path
    opencode_db: Path
    opencode_legacy_storage: Path
    pi_sessions: Path
    archive: Path | None = None
    antigravity_data: Path | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "claude_projects": str(self.claude_projects),
            "codex_sessions": str(self.codex_sessions),
            "codex_archived_sessions": str(self.codex_archived_sessions),
            "codex_session_index": str(self.codex_session_index),
            "cursor_projects": str(self.cursor_projects),
            "cursor_chats": str(self.cursor_chats),
            "devin_sessions_db": str(self.devin_sessions_db),
            "droid_sessions": str(self.droid_sessions),
            "opencode_db": str(self.opencode_db),
            "opencode_legacy_storage": str(self.opencode_legacy_storage),
            "pi_sessions": str(self.pi_sessions),
            "archive": str(self.archive) if self.archive is not None else None,
            "antigravity_data": (
                str(self.antigravity_data) if self.antigravity_data is not None else ""
            ),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Roots:
        archive = data.get("archive")
        antigravity_data = data.get("antigravity_data")
        return cls(
            claude_projects=Path(data["claude_projects"]),
            codex_sessions=Path(data["codex_sessions"]),
            codex_archived_sessions=Path(data["codex_archived_sessions"]),
            codex_session_index=Path(data["codex_session_index"]),
            cursor_projects=Path(data["cursor_projects"]),
            cursor_chats=Path(data["cursor_chats"]),
            devin_sessions_db=Path(data["devin_sessions_db"]),
            droid_sessions=Path(data["droid_sessions"]),
            opencode_db=Path(data["opencode_db"]),
            opencode_legacy_storage=Path(data["opencode_legacy_storage"]),
            pi_sessions=Path(data["pi_sessions"]),
            archive=Path(archive) if archive is not None else None,
            antigravity_data=(
                Path(antigravity_data) if antigravity_data not in (None, "") else None
            ),
        )


@dataclass(frozen=True, slots=True)
class DiscoveryContext:
    roots: Roots
    now_ms: int

    def __post_init__(self) -> None:
        _require_int("now_ms", self.now_ms, _I64_MIN, _I64_MAX)

    @classmethod
    def now(cls, roots: Roots) -> DiscoveryContext:
        return cls(roots=roots, now_ms=time.time_ns() // 1_000_000)

    def to_dict(self) -> dict[str, Any]:
        return {"roots": self.roots.to_dict(), "now_ms": self.now_ms}


@dataclass(frozen=True, slots=True)
class Fingerprint:
    signature: str
    title_mark: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"signature": self.signature}
        if self.title_mark is not None:
            out["title_mark"] = self.title_mark
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Fingerprint:
        title_mark = data.get("title_mark")
        return cls(
            signature=str(data["signature"]),
            title_mark=str(title_mark) if title_mark is not None else None,
        )


@dataclass(frozen=True, slots=True)
class FileIdentity:
    dev: int
    ino: int

    def __post_init__(self) -> None:
        _require_int("dev", self.dev, 0, _U64_MAX)
        _require_int("ino", self.ino, 0, _U64_MAX)

    def to_dict(self) -> dict[str, Any]:
        return {"dev": self.dev, "ino": self.ino}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FileIdentity:
        return cls(dev=int(data["dev"]), ino=int(data["ino"]))


@dataclass(frozen=True, slots=True)
class RawSession:
    key: SessionKey
    source: str
    dependencies: tuple[Path, ...]
    fingerprint: Fingerprint
    _native: NativeRawSession = field(repr=False, compare=False)

    def __reduce__(self) -> tuple[Any, ...]:
        raise TypeError("RawSession is bound to this process; re-run find_session")

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key.to_dict(),
            "source": self.source,
            "dependencies": [str(dep) for dep in self.dependencies],
            "fingerprint": self.fingerprint.to_dict(),
        }

    @classmethod
    def _from_native(cls, native: NativeRawSession) -> RawSession:
        return cls(
            key=SessionKey.from_dict(json.loads(native.key_json())),
            source=native.source,
            dependencies=tuple(native.dependencies),
            fingerprint=Fingerprint.from_dict(json.loads(native.fingerprint_json())),
            _native=native,
        )


@dataclass(frozen=True, slots=True)
class Session:
    key: SessionKey
    title: str | None
    title_origin: TitleOrigin | None
    source_updated_at: int | None
    cwd: Path | None
    branch: str | None
    started_at: int | None
    updated_at: int | None
    parent: SessionKey | None
    source: str
    archived: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key.to_dict(),
            "title": self.title,
            "title_origin": self.title_origin.value if self.title_origin is not None else None,
            "source_updated_at": self.source_updated_at,
            "cwd": str(self.cwd) if self.cwd is not None else None,
            "branch": self.branch,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "parent": self.parent.to_dict() if self.parent is not None else None,
            "source": self.source,
            "archived": self.archived,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Session:
        title_origin = data.get("title_origin")
        cwd = data.get("cwd")
        parent = data.get("parent")
        return cls(
            key=SessionKey.from_dict(data["key"]),
            title=data.get("title"),
            title_origin=TitleOrigin(title_origin) if title_origin is not None else None,
            source_updated_at=data.get("source_updated_at"),
            cwd=Path(cwd) if cwd is not None else None,
            branch=data.get("branch"),
            started_at=data.get("started_at"),
            updated_at=data.get("updated_at"),
            parent=SessionKey.from_dict(parent) if parent is not None else None,
            source=str(data["source"]),
            archived=bool(data["archived"]),
        )


@dataclass(frozen=True, slots=True)
class Entry:
    session: SessionKey
    index: int
    source_id: str
    timestamp: int | None
    timestamp_raw: str | None
    role: str
    kind: Kind
    origin: EntryOrigin
    subtype: str | None
    tool_name: str | None
    automated: bool
    text: str
    searchable: Searchable

    def to_dict(self) -> dict[str, Any]:
        return {
            "session": self.session.to_dict(),
            "index": self.index,
            "source_id": self.source_id,
            "timestamp": self.timestamp,
            "timestamp_raw": self.timestamp_raw,
            "role": self.role,
            "kind": self.kind.value,
            "origin": self.origin.value,
            "subtype": self.subtype,
            "tool_name": self.tool_name,
            "automated": self.automated,
            "text": self.text,
            "searchable": self.searchable.value,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Entry:
        return cls(
            session=SessionKey.from_dict(data["session"]),
            index=int(data["index"]),
            source_id=str(data["source_id"]),
            timestamp=data.get("timestamp"),
            timestamp_raw=data.get("timestamp_raw"),
            role=str(data["role"]),
            kind=Kind.parse(str(data["kind"])),
            origin=EntryOrigin.parse(data.get("origin")),
            subtype=data.get("subtype"),
            tool_name=data.get("tool_name"),
            automated=bool(data["automated"]),
            text=str(data["text"]),
            searchable=Searchable(data.get("searchable", "text")),
        )


@dataclass(frozen=True, slots=True)
class Diagnostic:
    agent: Agent | None
    source: str | None
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent.value if self.agent is not None else None,
            "source": self.source,
            "code": self.code,
            "message": self.message,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Diagnostic:
        agent = data.get("agent")
        return cls(
            agent=Agent.parse(str(agent)) if agent is not None else None,
            source=data.get("source"),
            code=str(data["code"]),
            message=str(data["message"]),
        )


@dataclass(frozen=True, slots=True)
class Discovery:
    sessions: tuple[RawSession, ...]
    diagnostics: tuple[Diagnostic, ...]
    advisories: tuple[Diagnostic, ...]
    complete_agents: frozenset[Agent]

    def to_dict(self) -> dict[str, Any]:
        ordered = sorted(self.sessions, key=lambda item: (item.key.agent.value, item.key.id))
        return {
            "sessions": [raw.to_dict() for raw in ordered],
            "diagnostics": [diag.to_dict() for diag in self.diagnostics],
            "advisories": [adv.to_dict() for adv in self.advisories],
            "complete_agents": sorted(agent.value for agent in self.complete_agents),
        }


@dataclass(frozen=True, slots=True)
class SessionList:
    schema_version: int
    sessions: tuple[Session, ...]
    diagnostics: tuple[Diagnostic, ...]
    advisories: tuple[Diagnostic, ...]
    complete_agents: frozenset[Agent]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "sessions": [session.to_dict() for session in self.sessions],
            "diagnostics": [diag.to_dict() for diag in self.diagnostics],
            "advisories": [adv.to_dict() for adv in self.advisories],
            "complete_agents": sorted(agent.value for agent in self.complete_agents),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SessionList:
        return cls(
            schema_version=int(data["schema_version"]),
            sessions=tuple(Session.from_dict(item) for item in data["sessions"]),
            diagnostics=tuple(Diagnostic.from_dict(item) for item in data["diagnostics"]),
            advisories=tuple(Diagnostic.from_dict(item) for item in data["advisories"]),
            complete_agents=frozenset(Agent.parse(str(item)) for item in data["complete_agents"]),
        )


@dataclass(frozen=True, slots=True)
class SessionLookup:
    raw: RawSession | None
    diagnostics: tuple[Diagnostic, ...]
    advisories: tuple[Diagnostic, ...]
    complete: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw.to_dict() if self.raw is not None else None,
            "diagnostics": [diag.to_dict() for diag in self.diagnostics],
            "advisories": [adv.to_dict() for adv in self.advisories],
            "complete": self.complete,
        }


@dataclass(frozen=True, slots=True)
class SessionTranscript:
    schema_version: int
    session: Session
    entries: tuple[Entry, ...]
    diagnostics: tuple[Diagnostic, ...]
    complete: bool
    recheck: bool
    next_offset: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "session": self.session.to_dict(),
            "entries": [entry.to_dict() for entry in self.entries],
            "diagnostics": [diag.to_dict() for diag in self.diagnostics],
            "complete": self.complete,
            "recheck": self.recheck,
            "next_offset": self.next_offset,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SessionTranscript:
        next_offset = data.get("next_offset")
        return cls(
            schema_version=int(data["schema_version"]),
            session=Session.from_dict(data["session"]),
            entries=tuple(Entry.from_dict(item) for item in data["entries"]),
            diagnostics=tuple(Diagnostic.from_dict(item) for item in data["diagnostics"]),
            complete=bool(data["complete"]),
            recheck=bool(data["recheck"]),
            next_offset=int(next_offset) if next_offset is not None else None,
        )


@dataclass(frozen=True, slots=True)
class SessionRead:
    transcript: SessionTranscript | None
    diagnostics: tuple[Diagnostic, ...]
    advisories: tuple[Diagnostic, ...]
    complete: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "transcript": self.transcript.to_dict() if self.transcript is not None else None,
            "diagnostics": [diag.to_dict() for diag in self.diagnostics],
            "advisories": [adv.to_dict() for adv in self.advisories],
            "complete": self.complete,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SessionRead:
        transcript = data.get("transcript")
        return cls(
            transcript=SessionTranscript.from_dict(transcript) if transcript is not None else None,
            diagnostics=tuple(Diagnostic.from_dict(item) for item in data["diagnostics"]),
            advisories=tuple(Diagnostic.from_dict(item) for item in data["advisories"]),
            complete=bool(data["complete"]),
        )


@dataclass(frozen=True, slots=True)
class TailCursor:
    offset: int = 0
    line: int = 0
    index: int = 0
    malformed: int = 0
    file_identity: FileIdentity | None = None
    prefix_digest: str | None = None

    def __post_init__(self) -> None:
        _require_int("offset", self.offset, 0, _U64_MAX)
        _require_int("line", self.line, 0, _U64_MAX)
        _require_int("index", self.index, 0, _U64_MAX)
        _require_int("malformed", self.malformed, 0, _U64_MAX)

    @classmethod
    def from_offset(cls, offset: int) -> TailCursor:
        return cls(offset=offset)

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "line": self.line,
            "index": self.index,
            "malformed": self.malformed,
            "file_identity": (
                self.file_identity.to_dict() if self.file_identity is not None else None
            ),
            "prefix_digest": self.prefix_digest,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TailCursor:
        file_identity = data.get("file_identity")
        return cls(
            offset=int(data["offset"]),
            line=int(data["line"]),
            index=int(data["index"]),
            malformed=int(data["malformed"]),
            file_identity=(
                FileIdentity.from_dict(file_identity) if file_identity is not None else None
            ),
            prefix_digest=data.get("prefix_digest"),
        )


@dataclass(frozen=True, slots=True)
class TailRead:
    schema_version: int
    session: Session
    entries: tuple[Entry, ...]
    next_cursor: TailCursor
    file_identity: FileIdentity
    diagnostics: tuple[Diagnostic, ...]
    complete: bool
    recheck: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "session": self.session.to_dict(),
            "entries": [entry.to_dict() for entry in self.entries],
            "next_cursor": self.next_cursor.to_dict(),
            "file_identity": self.file_identity.to_dict(),
            "diagnostics": [diag.to_dict() for diag in self.diagnostics],
            "complete": self.complete,
            "recheck": self.recheck,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TailRead:
        return cls(
            schema_version=int(data["schema_version"]),
            session=Session.from_dict(data["session"]),
            entries=tuple(Entry.from_dict(item) for item in data["entries"]),
            next_cursor=TailCursor.from_dict(data["next_cursor"]),
            file_identity=FileIdentity.from_dict(data["file_identity"]),
            diagnostics=tuple(Diagnostic.from_dict(item) for item in data["diagnostics"]),
            complete=bool(data["complete"]),
            recheck=bool(data["recheck"]),
        )
