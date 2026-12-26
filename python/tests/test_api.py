from __future__ import annotations

import dataclasses
import json
import pickle
import sqlite3
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from slugline import (
    SCHEMA_VERSION,
    TAIL_CHECK_BYTES,
    Agent,
    DiscoveryContext,
    Entry,
    EntryOrigin,
    FileIdentity,
    InvalidArgumentError,
    IoError,
    JsonError,
    Kind,
    OffsetOutOfBoundsError,
    ResumeRejectedError,
    Searchable,
    SessionKey,
    SluglineError,
    SqliteError,
    TailCursor,
    TimeError,
    discover,
    discover_agent,
    find_session,
    list_sessions,
    read_from_offset,
    read_raw,
    read_session,
    resolve_roots,
)
from slugline._native import NativeError
from slugline.errors import from_native_error

NOW_MS = 1_786_400_000_000


def _write_claude_session(home: Path, session_id: str, lines: list[dict[str, object]]) -> Path:
    path = home / ".claude" / "projects" / "demo" / f"{session_id}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines)
    path.write_text(body, encoding="utf-8")
    return path


def test_constants_and_enums() -> None:
    assert SCHEMA_VERSION == 1
    assert TAIL_CHECK_BYTES == 4096
    assert len(Agent) == 8
    assert Agent.parse("antigravity") is Agent.ANTIGRAVITY
    assert Agent.parse("claude") is Agent.CLAUDE
    assert Kind.parse("message") is Kind.MESSAGE
    assert EntryOrigin.parse("human") is EntryOrigin.HUMAN
    assert EntryOrigin.parse("future_origin") is EntryOrigin.UNKNOWN
    assert EntryOrigin.parse(None) is EntryOrigin.UNKNOWN

    with pytest.raises(InvalidArgumentError) as exc_info:
        Agent.parse("nope")
    assert exc_info.value.code == "invalid_argument"


def test_session_key_parse_coercion_and_reference() -> None:
    key = SessionKey.parse("claude:sess-1")
    from_str = SessionKey("claude", "sess-1")  # type: ignore[arg-type]
    assert key == SessionKey(Agent.CLAUDE, "sess-1") == from_str
    assert hash(key) == hash(from_str)
    assert from_str.reference == "claude:sess-1"
    assert str(key) == "claude:sess-1"

    with pytest.raises(InvalidArgumentError):
        SessionKey.parse("missing-colon")
    with pytest.raises(InvalidArgumentError):
        SessionKey.parse("claude:")
    with pytest.raises(InvalidArgumentError):
        SessionKey(Agent.CLAUDE, "")
    with pytest.raises(InvalidArgumentError):
        SessionKey("bogus", "x")  # type: ignore[arg-type]


def test_entry_from_dict_accepts_unknown_or_missing_origin() -> None:
    raw = {
        "session": {"agent": "claude", "id": "s1"},
        "index": 0,
        "source_id": "u1:0",
        "timestamp": None,
        "timestamp_raw": None,
        "role": "user",
        "kind": "message",
        "origin": "brand_new_origin",
        "subtype": None,
        "tool_name": None,
        "automated": False,
        "text": "hello",
        "searchable": "text",
    }
    entry = Entry.from_dict(raw)
    assert entry.origin is EntryOrigin.UNKNOWN
    assert entry.searchable is Searchable.TEXT

    del raw["origin"]
    assert Entry.from_dict(raw).origin is EntryOrigin.UNKNOWN


def test_resolve_roots_honours_env_overrides_and_ignores_unrelated_non_utf8(tmp_path: Path) -> None:
    custom_antigravity = tmp_path / "custom-antigravity"
    custom_claude = tmp_path / "custom-claude"
    custom_codex = tmp_path / "custom-codex"
    custom_xdg = tmp_path / "xdg-data"
    roots = resolve_roots(
        str(tmp_path),
        {
            "ANTIGRAVITY_APP_DATA_DIR": str(custom_antigravity),
            "CLAUDE_CONFIG_DIR": str(custom_claude),
            "CODEX_HOME": str(custom_codex),
            "XDG_DATA_HOME": str(custom_xdg),
            "UNRELATED_BAD_BYTES": "bad\udce9value",
        },
    )
    assert roots.antigravity_data == custom_antigravity
    assert roots.claude_projects == custom_claude / "projects"
    assert roots.codex_sessions == custom_codex / "sessions"
    assert roots.codex_session_index == custom_codex / "session_index.jsonl"
    assert roots.archive == custom_xdg / "ringleader" / "archive"

    with pytest.raises(InvalidArgumentError):
        resolve_roots(tmp_path, {"CODEX_HOME": "bad\udce9path"})


def test_discover_find_raw_session_semantics_and_read_raw(tmp_path: Path) -> None:
    _write_claude_session(
        tmp_path,
        "abc",
        [
            {
                "type": "user",
                "uuid": "u1",
                "sessionId": "abc",
                "timestamp": "2026-08-10T10:00:00Z",
                "message": {
                    "role": "user",
                    "content": "<system-reminder>ctx</system-reminder>\nPlease check this",
                },
            },
            {
                "type": "assistant",
                "uuid": "a1",
                "sessionId": "abc",
                "timestamp": "2026-08-10T10:00:02Z",
                "message": {"role": "assistant", "content": "Checked."},
            },
        ],
    )
    ctx = DiscoveryContext.now(resolve_roots(tmp_path, {}))
    assert ctx.now_ms > 0
    ctx = DiscoveryContext(roots=resolve_roots(tmp_path, {}), now_ms=NOW_MS)

    found1 = discover_agent(ctx, Agent.CLAUDE)
    found2 = discover_agent(ctx, "claude")
    assert found1 == found2
    assert Agent.CLAUDE in found1.complete_agents
    assert len(found1.sessions) == 1
    raw = found1.sessions[0]
    assert raw == found2.sessions[0]
    assert hash(raw) == hash(found2.sessions[0])
    assert "_native" not in repr(raw)
    assert raw.key == SessionKey(Agent.CLAUDE, "abc")
    assert raw.dependencies == (tmp_path / ".claude/projects/demo/abc.jsonl",)

    with pytest.raises(TypeError, match="bound to this process"):
        pickle.dumps(raw)

    tampered = dataclasses.replace(raw, key=SessionKey(Agent.CLAUDE, "other"))
    with pytest.raises(InvalidArgumentError):
        read_raw(ctx, tampered)

    with pytest.raises(InvalidArgumentError):
        discover_agent(ctx, "nope")

    lookup1 = find_session(ctx, "claude:abc")
    lookup2 = find_session(ctx, SessionKey(Agent.CLAUDE, "abc"))
    assert lookup1 == lookup2
    assert lookup1.complete is True
    assert lookup1.raw is not None
    transcript = read_raw(ctx, lookup1.raw)
    assert transcript.session.title == "Please check this"
    assert [entry.origin for entry in transcript.entries] == [
        EntryOrigin.SYSTEM,
        EntryOrigin.HUMAN,
        EntryOrigin.ASSISTANT,
    ]
    assert transcript.entries[0].automated is True
    assert transcript.entries[1].automated is False

    read = read_session(ctx, "claude:abc")
    assert read.complete is True
    assert read.transcript == transcript

    missing_read = read_session(ctx, "claude:does-not-exist")
    assert missing_read.complete is True
    assert missing_read.transcript is None

    listed = list_sessions(ctx)
    assert len(listed.sessions) == 1
    assert listed.sessions[0].title == "Please check this"

    with pytest.raises(FrozenInstanceError):
        transcript.session.title = "mutated"  # type: ignore[misc]


def test_sqlite_raw_session_reads_via_private_snapshot(tmp_path: Path) -> None:
    db_path = tmp_path / ".local/share/devin/cli/sessions.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    schema = (
        Path(__file__).resolve().parents[2] / "rust/tests/fixtures/sqlite/devin-schema.sql"
    ).read_text(encoding="utf-8")
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(schema)
        chat_msg = json.dumps(
            {
                "role": "user",
                "content": "Run checks",
                "metadata": {
                    "created_at": "2026-08-10T10:00:00Z",
                    "is_user_input": True,
                    "telemetry": {"source": "user"},
                },
            }
        )
        conn.execute(
            "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("dev1", "/fixture/ws", "Devin task", 1786356000, 1786356100, 1, 0),
        )
        conn.execute(
            "INSERT INTO message_nodes"
            "(session_id, node_id, parent_node_id, chat_message, created_at, metadata)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            ("dev1", 1, None, chat_msg, 1786356000, "{}"),
        )
        conn.commit()
    finally:
        conn.close()

    before = sorted(p.name for p in db_path.parent.iterdir())
    ctx = DiscoveryContext(roots=resolve_roots(tmp_path, {}), now_ms=NOW_MS)
    all_found = discover(ctx)
    assert Agent.DEVIN in all_found.complete_agents
    lookup = find_session(ctx, SessionKey(Agent.DEVIN, "dev1"))
    assert lookup.raw is not None
    transcript = read_raw(ctx, lookup.raw)
    assert transcript.session.title == "Devin task"
    assert [e.text for e in transcript.entries] == ["Run checks"]
    assert [e.origin for e in transcript.entries] == [EntryOrigin.HUMAN]
    after = sorted(p.name for p in db_path.parent.iterdir())
    assert after == before


def test_tail_read_and_typed_errors(tmp_path: Path) -> None:
    path = _write_claude_session(
        tmp_path,
        "tail1",
        [
            {
                "type": "user",
                "uuid": "u1",
                "sessionId": "tail1",
                "timestamp": "2026-08-10T10:00:00Z",
                "message": {"role": "user", "content": "First"},
            }
        ],
    )
    first = read_from_offset(Agent.CLAUDE, path, now_ms=NOW_MS)
    assert [entry.text for entry in first.entries] == ["First"]
    assert first.next_cursor.offset == path.stat().st_size

    with path.open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(
                {
                    "type": "user",
                    "uuid": "u2",
                    "sessionId": "tail1",
                    "timestamp": "2026-08-10T10:00:05Z",
                    "message": {"role": "user", "content": "Second"},
                },
                separators=(",", ":"),
            )
            + "\n"
        )
    second = read_from_offset(
        Agent.CLAUDE,
        path,
        cursor=first.next_cursor,
        seed=first.session,
        now_ms=NOW_MS,
    )
    assert [entry.text for entry in second.entries] == ["Second"]
    assert second.entries[0].index == 1

    with pytest.raises(OffsetOutOfBoundsError) as oob:
        read_from_offset(
            Agent.CLAUDE,
            path,
            cursor=TailCursor.from_offset(path.stat().st_size + 50),
            now_ms=NOW_MS,
        )
    assert oob.value.code == "offset_out_of_bounds"
    assert oob.value.path == path
    assert oob.value.offset == path.stat().st_size + 50
    assert oob.value.length == path.stat().st_size

    with pytest.raises(InvalidArgumentError) as bad_agent:
        read_from_offset(Agent.DEVIN, path, now_ms=NOW_MS)
    assert bad_agent.value.code == "invalid_argument"

    with pytest.raises(IoError) as missing:
        read_from_offset(Agent.CLAUDE, tmp_path / "missing.jsonl", now_ms=NOW_MS)
    assert missing.value.code == "io"
    assert missing.value.kind == "not_found"
    assert missing.value.path == tmp_path / "missing.jsonl"
    assert missing.value.errno is not None

    replacement = tmp_path / "replacement.jsonl"
    replacement.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    replacement.replace(path)
    with pytest.raises(ResumeRejectedError) as replaced:
        read_from_offset(
            Agent.CLAUDE,
            path,
            cursor=first.next_cursor,
            seed=first.session,
            now_ms=NOW_MS,
        )
    assert replaced.value.code == "resume_rejected"


def test_integer_bounds_and_bool_rejection(tmp_path: Path) -> None:
    roots = resolve_roots(tmp_path, {})
    for bad in (-1, 1 << 64, True):
        with pytest.raises(InvalidArgumentError):
            TailCursor.from_offset(bad)
    for bad_fi in ((-1, 0), (0, -1), (1 << 64, 0), (0, True)):
        with pytest.raises(InvalidArgumentError):
            FileIdentity(bad_fi[0], bad_fi[1])
    for bad_ts in (True, 1 << 63, -(1 << 63) - 1):
        with pytest.raises(InvalidArgumentError):
            DiscoveryContext(roots=roots, now_ms=bad_ts)
        with pytest.raises(InvalidArgumentError):
            read_from_offset(Agent.CLAUDE, tmp_path / "x.jsonl", now_ms=bad_ts)


def test_error_translation_and_pickling() -> None:
    assert isinstance(from_native_error(NativeError("json", "bad json", "{}")), JsonError)
    assert isinstance(from_native_error(NativeError("time", "bad time", "{}")), TimeError)
    assert isinstance(from_native_error(NativeError("sqlite", "db err", "{}")), SqliteError)
    cb = from_native_error(NativeError("callback", "cb err", "{}"))
    assert type(cb) is SluglineError
    assert cb.code == "callback"
    malformed = from_native_error(NativeError("only-one-arg"))
    assert type(malformed) is SluglineError
    bad_json = from_native_error(NativeError("io", "io err", "not-json"))
    assert isinstance(bad_json, IoError)
    assert bad_json.path is None

    for err in (
        InvalidArgumentError("bad"),
        ResumeRejectedError("changed"),
        OffsetOutOfBoundsError("oob", path=Path("/a/b"), offset=10, length=5),
        IoError("missing", path=Path("/a/b"), kind="not_found", errno=2),
        JsonError("bad json"),
        TimeError("bad time"),
        SqliteError("db err"),
    ):
        restored = pickle.loads(pickle.dumps(err))  # noqa: S301
        assert type(restored) is type(err)
        assert str(restored) == str(err)
        assert restored.code == err.code
        assert restored.__dict__ == err.__dict__


def test_usage_fact_parent_and_root_session_defaults() -> None:
    from slugline.usage import UsageCounts, UsageFact, UsageField, UsageKind

    session = SessionKey(Agent.CODEX, "child")
    parent = SessionKey(Agent.CODEX, "mid")
    root = SessionKey(Agent.CODEX, "top")

    legacy = UsageFact(
        session,
        Path("/synthetic/rollout.jsonl"),
        2,
        None,
        None,
        UsageKind.INCREMENTAL,
        None,
        UsageField.CODEX_LAST_TOKEN_USAGE,
        None,
        UsageCounts(input_tokens=1),
        None,
        None,
        None,
        None,
        None,
    )
    assert legacy.parent is None
    assert legacy.root_session is None

    with_lineage = UsageFact(
        session=session,
        source=Path("/synthetic/rollout.jsonl"),
        record_line=2,
        timestamp_ms=None,
        record_timestamp_ms=None,
        kind=UsageKind.INCREMENTAL,
        counter_scope=None,
        native_field=UsageField.CODEX_LAST_TOKEN_USAGE,
        native_event_id=None,
        counts=UsageCounts(input_tokens=1),
        cwd=None,
        model=None,
        provider=None,
        effort=None,
        provider_effort=None,
        parent=parent,
        root_session=root,
    )
    assert with_lineage.parent == parent
    assert with_lineage.root_session == root
