# slugline

Stateless, read-only Python bindings (PyO3 `abi3-py311` over the Rust core) for reading local
coding-agent session stores (Antigravity, Claude Code, Codex, Cursor, Devin, Droid, OpenCode, Pi).

## Usage

```python
import os
from pathlib import Path
import slugline

roots = slugline.resolve_roots(Path.home(), os.environ)
ctx = slugline.DiscoveryContext.now(roots)

listed = slugline.list_sessions(ctx)
for session in listed.sessions:
    print(session.key, session.title)

read = slugline.read_session(ctx, "claude:session-id")
if read.transcript is not None:
    human = [e for e in read.transcript.entries if e.origin is slugline.EntryOrigin.HUMAN]

path = Path("/path/to/transcript.jsonl")
first = slugline.read_from_offset(slugline.Agent.CLAUDE, path, now_ms=ctx.now_ms)
later = slugline.read_from_offset(
    slugline.Agent.CLAUDE,
    path,
    cursor=first.next_cursor,
    seed=first.session,
    now_ms=ctx.now_ms,
)
```

All errors inherit from `slugline.SluglineError` (`InvalidArgumentError`, `ResumeRejectedError`,
`OffsetOutOfBoundsError`, `IoError`, `JsonError`, `TimeError`, `SqliteError`). `RawSession` holds a
process-bound native snapshot handle and cannot be pickled; re-run `find_session` across processes.

## Native token usage

```python
from pathlib import Path

from slugline import Agent
from slugline.usage import UsageAdmission, UsageSource, read_usage

# This example assumes trusted configuration already established exclusive provenance.
report = read_usage([
    UsageSource(Agent.CODEX, Path("/trusted/isolated/codex"), UsageAdmission.EXCLUSIVE),
])
for fact in report.facts:
    print(fact.session, fact.kind, fact.timestamp_ms, fact.counts.input_tokens)
for coverage in report.coverage:
    if not coverage.complete:
        print(coverage.root, [diagnostic.code for diagnostic in coverage.diagnostics])
```

Use `EXCLUSIVE` only if everything eligible under that physical root has acceptable, externally
verified lineage, apart from what the call's exclusion list covers. Mark a mixed or unknown home
`MIXED_OR_UNKNOWN`, without trying to admit its children. Any batch containing an excluded or
mixed/unknown source opens no store and yields incomplete coverage. **An exclusive-only call cannot
detect omitted refused homes.** If two exclusive roots physically overlap, both are reported as
incomplete and skipped before discovery.

`read_usage(sources, exclude_file=PATH)` never opens the sessions and paths named in a JSON list,
reports each skipped entry as `EXCLUDED`, and raises on a missing or invalid list before any store
is opened. `None`, the default, excludes nothing. `read_usage_with_exclusions(sources, PATH)`
returns `UsageExclusionRead(read, matches, unmatched)` so callers can inspect matched and unmatched
entries without adding list entries to `UsageRead`; `unmatched` is `None` on an admission-refused
batch and is conclusive only when every source was scanned without skipping directories
(`not matches.folders`) or hitting a scan-limiting diagnostic. The [exclusion list
contract](https://github.com/nielsmadan/slugline/blob/main/spec/usage/README.md#exclusion-list)
gives the format, matching rules and limits. See the [usage contract](https://github.com/nielsmadan/slugline/blob/main/spec/usage/README.md)
for root layouts, incomplete coverage, and the distinction between an observation and a billable
increment.

## Development

```sh
just -f python/Justfile check
just -f python/Justfile check-package
```

See the [repository README](https://github.com/nielsmadan/slugline#readme) and
[`spec/README.md`](https://github.com/nielsmadan/slugline/blob/main/spec/README.md) for the model,
origins, and shared conformance fixtures.
