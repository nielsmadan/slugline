from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from typing import ParamSpec, TypeVar

from slugline import _native
from slugline.errors import InvalidArgumentError, from_native_error
from slugline.models import (
    _I64_MAX,
    _I64_MIN,
    Agent,
    Diagnostic,
    Discovery,
    DiscoveryContext,
    RawSession,
    Roots,
    Session,
    SessionKey,
    SessionList,
    SessionLookup,
    SessionRead,
    SessionTranscript,
    TailCursor,
    TailRead,
    _require_int,
)

_P = ParamSpec("_P")
_T = TypeVar("_T")

_ROOT_ENV_KEYS = frozenset(
    {
        "ANTIGRAVITY_APP_DATA_DIR",
        "CLAUDE_CONFIG_DIR",
        "SESSION_TRACKER_PROJECTS_DIR",
        "CODEX_HOME",
        "CODEX_SESSIONS_DIR",
        "CURSOR_DATA_DIR",
        "CURSOR_CONFIG_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "DEVIN_SESSIONS_DIR",
        "FACTORY_HOME_OVERRIDE",
        "OPENCODE_DB",
        "PI_SESSIONS_DIR",
        "PI_CODING_AGENT_SESSION_DIR",
        "PI_CODING_AGENT_DIR",
    }
)


def _call(fn: Callable[_P, _T], *args: _P.args, **kwargs: _P.kwargs) -> _T:
    try:
        return fn(*args, **kwargs)
    except _native.NativeError as exc:
        raise from_native_error(exc) from None


def _agent_str(agent: Agent | str) -> str:
    return Agent.parse(agent).value


def _key_dict(key: SessionKey | str) -> dict[str, str]:
    resolved = SessionKey.parse(key) if isinstance(key, str) else key
    return {"agent": resolved.agent.value, "id": resolved.id}


def _build_discovery(
    native_sessions: list[_native.NativeRawSession],
    meta_json: str,
) -> Discovery:
    meta = json.loads(meta_json)
    return Discovery(
        sessions=tuple(RawSession._from_native(item) for item in native_sessions),
        diagnostics=tuple(Diagnostic.from_dict(item) for item in meta["diagnostics"]),
        advisories=tuple(Diagnostic.from_dict(item) for item in meta["advisories"]),
        complete_agents=frozenset(Agent.parse(str(item)) for item in meta["complete_agents"]),
    )


def _filter_env(env: Mapping[str, str]) -> dict[str, str]:
    filtered: dict[str, str] = {}
    for key in _ROOT_ENV_KEYS:
        value = env.get(key)
        if value is None:
            continue
        if not isinstance(value, str):
            raise InvalidArgumentError(f"environment variable {key} must be a string")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise InvalidArgumentError(f"environment variable {key} is not valid UTF-8") from exc
        filtered[key] = value
    return filtered


def resolve_roots(home: str | os.PathLike[str], env: Mapping[str, str]) -> Roots:
    payload = _call(_native.resolve_roots, home, _filter_env(env))
    return Roots.from_dict(json.loads(payload))


def discover(ctx: DiscoveryContext) -> Discovery:
    native_sessions, meta_json = _call(_native.discover, json.dumps(ctx.to_dict()))
    return _build_discovery(native_sessions, meta_json)


def discover_agent(ctx: DiscoveryContext, agent: Agent | str) -> Discovery:
    native_sessions, meta_json = _call(
        _native.discover_agent,
        json.dumps(ctx.to_dict()),
        _agent_str(agent),
    )
    return _build_discovery(native_sessions, meta_json)


def list_sessions(ctx: DiscoveryContext) -> SessionList:
    payload = _call(_native.list_sessions, json.dumps(ctx.to_dict()))
    return SessionList.from_dict(json.loads(payload))


def find_session(ctx: DiscoveryContext, key: SessionKey | str) -> SessionLookup:
    native_raw, meta_json = _call(
        _native.find_session,
        json.dumps(ctx.to_dict()),
        json.dumps(_key_dict(key)),
    )
    meta = json.loads(meta_json)
    return SessionLookup(
        raw=RawSession._from_native(native_raw) if native_raw is not None else None,
        diagnostics=tuple(Diagnostic.from_dict(item) for item in meta["diagnostics"]),
        advisories=tuple(Diagnostic.from_dict(item) for item in meta["advisories"]),
        complete=bool(meta["complete"]),
    )


def read_session(ctx: DiscoveryContext, key: SessionKey | str) -> SessionRead:
    payload = _call(
        _native.read_session,
        json.dumps(ctx.to_dict()),
        json.dumps(_key_dict(key)),
    )
    return SessionRead.from_dict(json.loads(payload))


def read_raw(ctx: DiscoveryContext, raw: RawSession) -> SessionTranscript:
    if not isinstance(raw, RawSession) or not isinstance(raw._native, _native.NativeRawSession):
        raise InvalidArgumentError("raw must be a RawSession returned by discover or find_session")
    native_key = SessionKey.from_dict(json.loads(raw._native.key_json()))
    if raw.key != native_key or raw.source != raw._native.source:
        raise InvalidArgumentError("raw session metadata does not match its native handle")
    payload = _call(_native.read_raw, json.dumps(ctx.to_dict()), raw._native)
    return SessionTranscript.from_dict(json.loads(payload))


def read_from_offset(
    agent: Agent | str,
    path: str | os.PathLike[str],
    *,
    cursor: TailCursor | None = None,
    seed: Session | None = None,
    now_ms: int,
) -> TailRead:
    _require_int("now_ms", now_ms, _I64_MIN, _I64_MAX)
    resolved_cursor = cursor if cursor is not None else TailCursor()
    seed_json = json.dumps(seed.to_dict()) if seed is not None else None
    payload = _call(
        _native.read_from_offset,
        _agent_str(agent),
        path,
        json.dumps(resolved_cursor.to_dict()),
        seed_json,
        now_ms,
    )
    return TailRead.from_dict(json.loads(payload))
