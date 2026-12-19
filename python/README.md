# slugline

Stateless, read-only Python bindings (PyO3 `abi3-py311` over the Rust core) for reading local
coding-agent session stores (Claude Code, Codex, Cursor, Devin, Droid, OpenCode, Pi).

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

## Development

```sh
just -f python/Justfile check
just -f python/Justfile check-package
```

See the [repository README](https://github.com/nielsmadan/slugline#readme) and
[`spec/README.md`](https://github.com/nielsmadan/slugline/blob/main/spec/README.md) for the model,
origins, and shared conformance fixtures.
