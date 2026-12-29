from __future__ import annotations

import json
import os
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum, auto
from pathlib import Path
from typing import Any

from slugline import _native
from slugline._api import _call
from slugline.models import Agent, SessionKey

__all__ = [
    "ExclusionMatches",
    "UsageAdmission",
    "UsageCode",
    "UsageCounterScope",
    "UsageCounterSeries",
    "UsageCounts",
    "UsageCoverage",
    "UsageDiagnostic",
    "UsageExclusionRead",
    "UsageFact",
    "UsageField",
    "UsageKind",
    "UsageRead",
    "UsageSource",
    "read_usage",
    "read_usage_with_exclusions",
]


class UsageAdmission(StrEnum):
    EXCLUSIVE = "exclusive"
    EXCLUDED = "excluded"
    MIXED_OR_UNKNOWN = "mixed_or_unknown"


class UsageKind(StrEnum):
    INCREMENTAL = "incremental"
    CUMULATIVE = "cumulative"
    WHOLE_SESSION = "whole_session"


class UsageCounterScope(StrEnum):
    REPORTED_SESSION_IN_SOURCE = "reported_session_in_source"


class UsageField(StrEnum):
    ANTIGRAVITY_PLANNER_RESPONSE_USAGE = "antigravity_planner_response_usage"
    ANTIGRAVITY_CHECKPOINT_USAGE = "antigravity_checkpoint_usage"
    CLAUDE_MESSAGE_USAGE = "claude_message_usage"
    CODEX_LAST_TOKEN_USAGE = auto()
    CODEX_TOTAL_TOKEN_USAGE = auto()
    PI_MESSAGE_USAGE = "pi_message_usage"
    PI_USAGE_ENTRY = "pi_usage_entry"
    PI_COMPACTION_USAGE = "pi_compaction_usage"
    PI_BRANCH_SUMMARY_USAGE = "pi_branch_summary_usage"
    PI_TOOL_RESULT_USAGE = "pi_tool_result_usage"


class UsageCode(StrEnum):
    EXCLUDED = "excluded"
    MIXED_OR_UNKNOWN = "mixed_or_unknown"
    CONFLICTING_ADMISSION = "conflicting_admission"
    INVALID_ROOT = "invalid_root"
    UNSUPPORTED_HARNESS = "unsupported_harness"
    UNSUPPORTED_FORMAT = "unsupported_format"
    SOURCE_UNAVAILABLE = "source_unavailable"
    UNSAFE_PATH = "unsafe_path"
    SOURCE_CHANGED = "source_changed"
    MALFORMED_RECORD = "malformed_record"
    INCOMPLETE_RECORD = "incomplete_record"
    MISSING_SESSION_ID = "missing_session_id"
    MISSING_USAGE = "missing_usage"
    INVALID_USAGE = "invalid_usage"
    INVALID_TIMESTAMP = "invalid_timestamp"


@dataclass(frozen=True, slots=True)
class UsageSource:
    agent: Agent
    root: Path
    admission: UsageAdmission


@dataclass(frozen=True, slots=True)
class UsageCounts:
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_input_tokens: int | None = None
    cache_write_input_tokens: int | None = None
    cache_write_5m_input_tokens: int | None = None
    cache_write_1h_input_tokens: int | None = None
    reasoning_output_tokens: int | None = None
    image_output_tokens: int | None = None
    total_tokens: int | None = None


@dataclass(frozen=True, slots=True)
class UsageCounterSeries:
    session: SessionKey
    source: Path
    scope: UsageCounterScope


@dataclass(frozen=True, slots=True)
class UsageFact:
    session: SessionKey
    source: Path
    record_line: int
    timestamp_ms: int | None
    record_timestamp_ms: int | None
    kind: UsageKind
    counter_scope: UsageCounterScope | None
    native_field: UsageField
    native_event_id: str | None
    counts: UsageCounts
    cwd: str | None
    model: str | None
    provider: str | None
    effort: str | None
    provider_effort: str | None
    parent: SessionKey | None = None
    root_session: SessionKey | None = None

    @property
    def counter_series(self) -> UsageCounterSeries | None:
        if self.counter_scope is None:
            return None
        return UsageCounterSeries(self.session, self.source, self.counter_scope)


@dataclass(frozen=True, slots=True)
class UsageDiagnostic:
    code: UsageCode
    source: Path | None
    record_line: int | None
    record_timestamp_ms: int | None


@dataclass(frozen=True, slots=True)
class UsageCoverage:
    agent: Agent
    root: Path
    complete: bool
    diagnostics: tuple[UsageDiagnostic, ...]


@dataclass(frozen=True, slots=True)
class UsageRead:
    facts: tuple[UsageFact, ...]
    coverage: tuple[UsageCoverage, ...]
    complete: bool


@dataclass(frozen=True, slots=True)
class ExclusionMatches:
    entries: tuple[str, ...]
    folders: bool
    left_out: bool


@dataclass(frozen=True, slots=True)
class UsageExclusionRead:
    read: UsageRead
    matches: ExclusionMatches
    unmatched: tuple[str, ...] | None


def _fact(data: dict[str, Any]) -> UsageFact:
    return UsageFact(
        session=SessionKey.from_dict(data["session"]),
        source=Path(data["source"]),
        record_line=data["record_line"],
        timestamp_ms=data["timestamp_ms"],
        record_timestamp_ms=data["record_timestamp_ms"],
        kind=UsageKind(data["kind"]),
        counter_scope=(UsageCounterScope(data["counter_scope"]) if data["counter_scope"] else None),
        native_field=UsageField(data["native_field"]),
        native_event_id=data["native_event_id"],
        counts=UsageCounts(**data["counts"]),
        cwd=data["cwd"],
        model=data["model"],
        provider=data["provider"],
        effort=data["effort"],
        provider_effort=data["provider_effort"],
        parent=SessionKey.from_dict(data["parent"]) if data["parent"] is not None else None,
        root_session=(
            SessionKey.from_dict(data["root_session"]) if data["root_session"] is not None else None
        ),
    )


def _coverage(data: dict[str, Any]) -> UsageCoverage:
    return UsageCoverage(
        agent=Agent(data["agent"]),
        root=Path(data["root"]),
        complete=data["complete"],
        diagnostics=tuple(
            UsageDiagnostic(
                code=UsageCode(item["code"]),
                source=Path(item["source"]) if item["source"] is not None else None,
                record_line=item["record_line"],
                record_timestamp_ms=item["record_timestamp_ms"],
            )
            for item in data["diagnostics"]
        ),
    )


def _sources_json(sources: Iterable[UsageSource]) -> str:
    payload = [
        {"agent": source.agent.value, "root": str(source.root), "admission": source.admission.value}
        for source in sources
    ]
    return json.dumps(payload)


def _read(data: dict[str, Any]) -> UsageRead:
    return UsageRead(
        facts=tuple(_fact(item) for item in data["facts"]),
        coverage=tuple(_coverage(item) for item in data["coverage"]),
        complete=bool(data["complete"]),
    )


def read_usage(
    sources: Iterable[UsageSource], *, exclude_file: str | os.PathLike[str] | None = None
) -> UsageRead:
    data = json.loads(_call(_native.read_usage, _sources_json(sources), exclude_file))
    return _read(data)


def read_usage_with_exclusions(
    sources: Iterable[UsageSource], exclude_file: str | os.PathLike[str]
) -> UsageExclusionRead:
    read_json, report_json = _call(
        _native.read_usage_with_exclusions, _sources_json(sources), exclude_file
    )
    report = json.loads(report_json)
    unmatched = report["unmatched"]
    return UsageExclusionRead(
        read=_read(json.loads(read_json)),
        matches=ExclusionMatches(
            entries=tuple(report["entries"]),
            folders=bool(report["folders"]),
            left_out=bool(report["left_out"]),
        ),
        unmatched=tuple(unmatched) if unmatched is not None else None,
    )
