from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from slugline import (
    SCHEMA_VERSION,
    Agent,
    DiscoveryContext,
    InvalidArgumentError,
    IoError,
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
from slugline.usage import (
    ExclusionMatches,
    UsageAdmission,
    UsageCode,
    UsageExclusionRead,
    UsageKind,
    UsageRead,
    UsageSource,
    read_usage,
    read_usage_with_exclusions,
)


def _usage_fixture(name: str) -> dict[str, Any]:
    path = Path(__file__).resolve().parents[2] / "spec" / "usage" / name
    if not path.is_file() and "SLUGLINE_REQUIRE_FIXTURES" not in os.environ:
        pytest.skip(f"shared usage fixture {name} is not installed")
    fixture: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return fixture


def _write_files(root: Path, files: dict[str, Any]) -> None:
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(_content_bytes(content))


def _rooted(root: Path, sources: list[dict[str, str]]) -> list[UsageSource]:
    return [
        UsageSource(
            Agent(source["agent"]), root / source["root"], UsageAdmission(source["admission"])
        )
        for source in sources
    ]


def _exclusion_home(home: Path, fixture: dict[str, Any]) -> list[UsageSource]:
    _write_files(home, fixture["files"])
    for link, target_name in fixture["links"].items():
        (home / link).symlink_to(target_name)
    return _rooted(home, fixture["sources"])


def test_native_usage_fixture(tmp_path: Path) -> None:
    fixture = _usage_fixture("native.json")
    root = tmp_path.resolve()
    _write_files(root, fixture["files"])

    def check_batch(sources_key: str, expect_key: str) -> UsageRead:
        result = read_usage(_rooted(root, fixture[sources_key]))
        encoded = json.dumps(asdict(result), default=str)
        assert _matches(fixture[expect_key], json.loads(encoded), str(root), "usage") is None
        assert "TRANSCRIPT_CANARY" not in encoded
        return result

    check_batch("refused_sources", "expect_refused")
    result = check_batch("sources", "expect")
    cumulative = [fact for fact in result.facts if fact.kind is UsageKind.CUMULATIVE]
    first, second, decrease, child_first, child_second, archived = cumulative
    assert first.counter_series is not None
    assert child_first.counter_series is not None
    assert second.counter_series == decrease.counter_series == first.counter_series
    assert child_first.counter_series == child_second.counter_series
    assert len({first.counter_series, child_first.counter_series, archived.counter_series}) == 3
    assert [fact.counts.input_tokens for fact in cumulative] == [120, 150, 8, 10, 25, 120]


@pytest.mark.parametrize("relative", ["run-1/agent-a123.jsonl", "step.jsonl"])
def test_claude_workflow_usage(tmp_path: Path, relative: str) -> None:
    root = tmp_path.resolve()
    parent_id = "11111111-1111-4111-8111-111111111111"
    workflows = f"-fixture/{parent_id}/subagents/workflows"
    _write_files(
        root,
        {
            f"{workflows}/{relative}": [
                {
                    "type": "assistant",
                    "agentId": "a123",
                    "sessionId": parent_id,
                    "message": {"id": "msg-step", "usage": {"input_tokens": 20}},
                }
            ],
            f"{workflows}/run-1/journal.jsonl": [{"type": "workflow_started"}],
        },
    )
    result = read_usage([UsageSource(Agent.CLAUDE, root, UsageAdmission.EXCLUSIVE)])
    (fact,) = result.facts
    assert result.complete
    assert result.coverage[0].diagnostics == ()
    assert fact.source == root / workflows / relative
    assert fact.session == SessionKey(Agent.CLAUDE, "a123")
    assert fact.parent == fact.root_session == SessionKey(Agent.CLAUDE, parent_id)
    assert fact.native_event_id == "msg-step"
    assert fact.counts.input_tokens == 20


@contextmanager
def _unopenable(paths: list[Path]) -> Iterator[None]:
    modes = {path: path.stat().st_mode for path in paths}
    try:
        for path in paths:
            path.chmod(0)
        yield
    finally:
        for path, mode in modes.items():
            path.chmod(mode)


def _diagnostics(result: UsageRead) -> list[tuple[str, str]]:
    return sorted(
        (item.code.value, str(item.source)) for row in result.coverage for item in row.diagnostics
    )


def _noted(code: UsageCode, paths: list[Path]) -> list[tuple[str, str]]:
    return sorted((code.value, str(path)) for path in paths)


def test_usage_exclusion_fixture(tmp_path: Path) -> None:
    fixture = _usage_fixture("exclusions.json")
    home = tmp_path.resolve()
    sources = _exclusion_home(home, fixture)
    exclude_file = home / "exclude.json"
    for case in fixture["valid"]:
        name = case["name"]
        exclude_file.write_text(
            json.dumps(case["list"]).replace("{home}", str(home)), encoding="utf-8"
        )
        excluded = [home / relative for relative in case["excluded"]]
        unread = excluded + [home / relative for relative in case.get("unread", [])]
        expected = {
            home / relative
            for relative in fixture["readable"]
            if not any((home / relative).is_relative_to(entry) for entry in unread)
        }
        held = [path for path in unread if path.exists()]
        # Any attempt to open a mode-0 entry would add a source_unavailable diagnostic.
        with _unopenable(held):
            result = read_usage(sources, exclude_file=exclude_file)
            report = read_usage_with_exclusions(sources, exclude_file)
            unlisted = read_usage(sources)
        assert report.read == result, name
        expected_unmatched = sorted(
            entry.replace("{home}", str(home)) for entry in case.get("unmatched", [])
        )
        assert report.unmatched is not None, name
        assert sorted(report.unmatched) == expected_unmatched, name
        assert report.matches.left_out is bool(excluded), name
        assert set(asdict(report.read)) == {"facts", "coverage", "complete"}, name
        assert _diagnostics(result) == _noted(UsageCode.EXCLUDED, excluded), name
        assert {fact.source for fact in result.facts} == expected, name
        assert result.complete is not bool(excluded), name
        assert _diagnostics(unlisted) == _noted(UsageCode.SOURCE_UNAVAILABLE, held), (
            f"{name}: permission checks need a non-root user"
        )


def test_usage_exclusion_report_moved_path_and_refused_batch(tmp_path: Path) -> None:
    home = tmp_path.resolve()
    rollout = "rollout-2026-12-20T23-58-00-11111111-1111-4111-8111-111111111111.jsonl"
    content = [
        {"type": "session_meta", "payload": {"id": "native-thread"}},
        {
            "type": "event_msg",
            "payload": {"type": "token_count", "info": {"last_token_usage": {"input_tokens": 4}}},
        },
    ]
    _write_files(home, {f"codex/sessions/2026/12/20/{rollout}": content})
    original = home / "codex/sessions/2026/12/20" / rollout
    moved = home / "codex/archived_sessions" / rollout
    exclude_file = home / "exclude.json"
    exclude_file.write_text(
        json.dumps(
            {
                "version": 1,
                "sessions": ["codex:PRIVATE-absent-id"],
                "paths": [str(original)],
            }
        ),
        encoding="utf-8",
    )

    moved.parent.mkdir(parents=True, exist_ok=True)
    original.rename(moved)

    sources = [UsageSource(Agent.CODEX, home / "codex", UsageAdmission.EXCLUSIVE)]
    report = read_usage_with_exclusions(sources, exclude_file)
    assert isinstance(report, UsageExclusionRead)
    assert report.read.complete is True
    assert len(report.read.facts) == 1
    assert report.read.facts[0].source == moved
    assert report.matches == ExclusionMatches(entries=(), folders=False, left_out=False)
    assert report.unmatched == ("codex:PRIVATE-absent-id", str(original))
    assert "PRIVATE" not in json.dumps(asdict(report.read), default=str)

    refused = read_usage_with_exclusions(
        [*sources, UsageSource(Agent.CODEX, home / "mixed", UsageAdmission.MIXED_OR_UNKNOWN)],
        exclude_file,
    )
    assert refused.read.complete is False
    assert refused.matches == ExclusionMatches(entries=(), folders=False, left_out=False)
    assert refused.unmatched is None


def test_invalid_exclusion_lists_raise(tmp_path: Path) -> None:
    fixture = _usage_fixture("exclusions.json")
    home = tmp_path.resolve()
    sources = _exclusion_home(home, fixture)
    exclude_file = home / "exclude.json"
    with pytest.raises(IoError) as missing:
        read_usage(sources, exclude_file=exclude_file)
    assert missing.value.kind == "not_found"
    with pytest.raises(IoError):
        read_usage(sources, exclude_file="")
    for case in fixture["invalid"]:
        exclude_file.write_text(case["text"], encoding="utf-8")
        with pytest.raises(InvalidArgumentError):
            read_usage(sources, exclude_file=str(exclude_file))


REQUIRED = frozenset(
    {
        "antigravity",
        "antigravity_native",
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
