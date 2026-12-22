from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from slugline import (
    SCHEMA_VERSION,
    Agent,
    DiscoveryContext,
    SessionKey,
    SluglineError,
    TailCursor,
    TailRead,
    discover,
    discover_agent,
    list_sessions,
    read_from_offset,
    read_session,
    resolve_roots,
)
from slugline.usage import UsageAdmission, UsageKind, UsageRead, UsageSource, read_usage


def test_native_usage_fixture(tmp_path: Path) -> None:
    path = Path(__file__).resolve().parents[2] / "spec" / "usage" / "native.json"
    if not path.is_file() and "SLUGLINE_REQUIRE_FIXTURES" not in os.environ:
        pytest.skip("shared usage fixture is not installed")
    fixture = json.loads(path.read_text(encoding="utf-8"))
    root = tmp_path.resolve()
    for relative, content in fixture["files"].items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(_content_bytes(content))

    def check_batch(sources_key: str, expect_key: str) -> UsageRead:
        result = read_usage(
            UsageSource(
                Agent(source["agent"]), root / source["root"], UsageAdmission(source["admission"])
            )
            for source in fixture[sources_key]
        )
        encoded = json.dumps(asdict(result), default=str)
        assert _matches(fixture[expect_key], json.loads(encoded), str(root), "usage") is None
        assert "TRANSCRIPT_CANARY" not in encoded
        return result

    check_batch("refused_sources", "expect_refused")
    result = check_batch("sources", "expect")
    cumulative = [fact for fact in result.facts if fact.kind is UsageKind.CUMULATIVE]
    first, second, decrease, archived = cumulative
    assert first.counter_series is not None
    assert second.counter_series == decrease.counter_series == first.counter_series
    assert len({first.counter_series, archived.counter_series}) == 2
    assert [fact.counts.input_tokens for fact in cumulative] == [120, 150, 8, 120]


REQUIRED = frozenset(
    {
        "antigravity",
        "claude",
        "codex",
        "cursor",
        "devin",
        "droid",
        "opencode",
        "pi",
        "origins",
        "tail_read",
        "diagnostics",
    }
)
OPS = frozenset({"discover", "list_sessions", "read_session", "tail_read"})
FIXTURE_KEYS = frozenset(
    {"schema_version", "description", "now_ms", "mtime_ms", "files", "databases", "cases"}
)
DATABASE_KEYS = frozenset({"schema_sql", "seed_sql"})
CASE_KEYS = frozenset({"name", "op", "agent", "key", "path", "steps", "expect"})
STEP_KEYS = frozenset({"append", "replace", "cursor", "seed", "expect", "error"})


def _content_bytes(content: str | list[Any]) -> bytes:
    if isinstance(content, str):
        return content.encode("utf-8")
    parts: list[str] = []
    for line in content:
        if isinstance(line, str):
            parts.append(f"{line}\n")
        else:
            encoded = json.dumps(line, separators=(",", ":"), ensure_ascii=False)
            parts.append(f"{encoded}\n")
    return "".join(parts).encode("utf-8")


def _set_mtime(path: Path, mtime_ms: int) -> None:
    mtime_ns = mtime_ms * 1_000_000
    os.utime(path, ns=(mtime_ns, mtime_ns))


def _write_file(path: Path, content: str | list[Any], mtime_ms: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_content_bytes(content))
    _set_mtime(path, mtime_ms)


def _append_file(path: Path, content: str | list[Any], mtime_ms: int) -> None:
    with path.open("ab") as handle:
        handle.write(_content_bytes(content))
    _set_mtime(path, mtime_ms)


def _build_home(home: Path, fixture: dict[str, Any]) -> None:
    mtime_ms = int(fixture["mtime_ms"])
    for rel, content in fixture.get("files", {}).items():
        _write_file(home / rel, content, mtime_ms)
    for rel, database in fixture.get("databases", {}).items():
        assert set(database) <= DATABASE_KEYS, f"unknown database keys: {set(database)}"
        path = home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        try:
            connection.executescript(database["schema_sql"])
            seed_sql = database.get("seed_sql", "")
            if seed_sql:
                connection.executescript(seed_sql)
        finally:
            connection.close()
        for suffix in ("", "-wal", "-shm"):
            sidecar = Path(f"{path}{suffix}")
            if sidecar.exists():
                _set_mtime(sidecar, mtime_ms)


def _matches(expected: Any, actual: Any, home: str, at: str) -> str | None:
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key, value in expected.items():
            sub_at = f"{at}.{key}"
            if key not in actual:
                return f"{sub_at}: missing in actual"
            found = actual[key]
            if (
                key in {"diagnostics", "advisories"}
                and isinstance(value, list)
                and isinstance(found, list)
            ):
                err = _unordered_matches(value, found, home, sub_at)
                if err is not None:
                    return err
            else:
                err = _matches(value, found, home, sub_at)
                if err is not None:
                    return err
        return None
    if isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            return f"{at}: expected {len(expected)} items, found {len(actual)}: {actual!r}"
        for idx, (want, got) in enumerate(zip(expected, actual, strict=True)):
            err = _matches(want, got, home, f"{at}[{idx}]")
            if err is not None:
                return err
        return None
    if isinstance(expected, str) and isinstance(actual, str):
        resolved = expected.replace("{home}", home)
        if resolved == actual:
            return None
        return f"{at}: expected {resolved!r}, found {actual!r}"
    if type(expected) is not type(actual):
        return f"{at}: expected {expected!r}, found {actual!r}"
    if expected == actual:
        return None
    return f"{at}: expected {expected!r}, found {actual!r}"


def _unordered_matches(want: list[Any], got: list[Any], home: str, at: str) -> str | None:
    if len(want) != len(got):
        return f"{at}: expected (in any order) {want!r}, found {got!r}"
    used = [False] * len(got)

    def assign(pos: int) -> bool:
        if pos == len(want):
            return True
        for idx in range(len(got)):
            if not used[idx] and _matches(want[pos], got[idx], home, "") is None:
                used[idx] = True
                if assign(pos + 1):
                    return True
                used[idx] = False
        return False

    if assign(0):
        return None
    return f"{at}: expected (in any order) {want!r}, found {got!r}"


def _assert_matches(name: str, expected: Any, actual: Any, home: str) -> None:
    assert expected is not None, f"{name}: missing expect"
    err = _matches(expected, actual, home, "$")
    assert err is None, f"{name}: {err}\nactual: {json.dumps(actual, indent=2)}"


def _run_tail(name: str, case: dict[str, Any], home: Path, now_ms: int, mtime_ms: int) -> None:
    agent = Agent(case["agent"])
    path = home / case["path"]
    steps: list[dict[str, Any]] = case.get("steps", [])
    assert steps, f"{name}: no steps"
    last: TailRead | None = None
    for idx, step in enumerate(steps):
        assert set(step) <= STEP_KEYS, f"{name} step {idx}: unknown step keys: {set(step)}"
        step_name = f"{name} step {idx}"
        if "replace" in step and step["replace"] is not None:
            _write_file(path, step["replace"], mtime_ms)
        if "append" in step and step["append"] is not None:
            _append_file(path, step["append"], mtime_ms)
        if "cursor" in step and step["cursor"] is not None:
            cursor = TailCursor.from_dict(step["cursor"])
        else:
            cursor = last.next_cursor if last is not None else TailCursor()
        seed_spec = step.get("seed", "previous")
        if seed_spec is None:
            seed = None
        elif seed_spec == "previous":
            seed = last.session if last is not None else None
        else:
            raise AssertionError(f"{step_name}: unknown seed {seed_spec!r}")
        expected_error = step.get("error")
        if expected_error is not None:
            with pytest.raises(SluglineError) as exc_info:
                read_from_offset(agent, path, cursor=cursor, seed=seed, now_ms=now_ms)
            assert exc_info.value.code == expected_error, (
                f"{step_name}: expected {expected_error}, got {exc_info.value.code}"
            )
        else:
            result = read_from_offset(agent, path, cursor=cursor, seed=seed, now_ms=now_ms)
            _assert_matches(step_name, step.get("expect"), result.to_dict(), str(home))
            if last is not None:
                assert result.file_identity == last.file_identity, step_name
            last = result


def _fixtures_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "spec" / "fixtures"


def test_every_spec_fixture_passes() -> None:
    fixtures_dir = _fixtures_dir()
    if not fixtures_dir.is_dir():
        if os.environ.get("SLUGLINE_REQUIRE_FIXTURES") == "1":
            raise AssertionError(f"spec fixtures are required but {fixtures_dir} is missing")
        pytest.skip(f"skipping conformance: {fixtures_dir} is absent")

    paths = sorted(fixtures_dir.iterdir())
    ran: set[str] = set()
    ops_seen: set[str] = set()
    read_agents: set[Agent] = set()
    tail_agents: set[Agent] = set()

    for path in paths:
        assert path.suffix == ".json", f"unexpected file in spec/fixtures: {path}"
        stem = path.stem
        fixture: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        assert set(fixture) <= FIXTURE_KEYS, f"{stem}: unknown keys {set(fixture)}"
        assert fixture["schema_version"] == SCHEMA_VERSION, stem
        assert fixture["description"], f"{stem}: no description"
        cases: list[dict[str, Any]] = fixture["cases"]
        assert cases, f"{stem}: no cases"
        names = [case["name"] for case in cases]
        assert len(names) == len(set(names)), f"{stem}: duplicate case names"

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _build_home(home, fixture)
            ctx = DiscoveryContext(
                roots=resolve_roots(home, {}),
                now_ms=int(fixture["now_ms"]),
            )
            home_str = str(home)
            for case in cases:
                assert set(case) <= CASE_KEYS, f"{stem}: unknown case keys {set(case)}"
                name = f"{stem}/{case['name']}"
                op = case["op"]
                assert op in OPS, f"{name}: unknown op {op}"
                ops_seen.add(op)
                if op == "discover":
                    found = (
                        discover_agent(ctx, Agent(case["agent"]))
                        if case.get("agent") is not None
                        else discover(ctx)
                    )
                    _assert_matches(name, case.get("expect"), found.to_dict(), home_str)
                elif op == "list_sessions":
                    listed = list_sessions(ctx)
                    _assert_matches(name, case.get("expect"), listed.to_dict(), home_str)
                elif op == "read_session":
                    key = SessionKey.parse(case["key"])
                    read_agents.add(key.agent)
                    read = read_session(ctx, key)
                    _assert_matches(name, case.get("expect"), read.to_dict(), home_str)
                else:
                    agent = Agent(case["agent"])
                    tail_agents.add(agent)
                    _run_tail(name, case, home, int(fixture["now_ms"]), int(fixture["mtime_ms"]))
        ran.add(stem)

    missing = sorted(REQUIRED - ran)
    assert not missing, f"missing fixtures: {missing}"
    assert ops_seen == OPS
    assert read_agents == set(Agent)
    assert tail_agents == set(Agent)
