# Native token observations

Python: `slugline.usage.read_usage(Iterable[UsageSource]) -> UsageRead`. Rust:
`slugline::usage::read_usage(&[UsageSource]) -> UsageRead`. Each result carries facts and coverage
per requested source, in source request order. The library does not choose roots, aggregate, price,
filter dates, or join sessions.

## Admission and coverage

Each source specifies an agent, an absolute physical root, and one of three required admissions:

| Admission | Meaning |
| --- | --- |
| `EXCLUSIVE` | Trusted configuration established that the entire root is free of excluded lineage, including copies, forks and inherited content. |
| `EXCLUDED` | The caller excluded the root. |
| `MIXED_OR_UNKNOWN` | The caller could not establish safe lineage for the whole root before reading. |

Use physical paths from trusted configuration, not symlink aliases, volume aliases, paths supplied by
a transcript, or arbitrary parent directories. The attestation must cover the real filesystem scope,
including any alternate names and writers that can move records into the scope during a read. The
reader does not authenticate that attestation; if provenance can only be established by opening
records, mark the root `MIXED_OR_UNKNOWN`. Do not
promote a child of a mixed home to `EXCLUSIVE` without separate trusted provenance. Submit all
related requests together: overlapping inputs in the batch are refused, including ambiguous
case/Unicode path comparisons. There is no ambient home, environment or transcript-based root
lookup. Root and child components are opened without following symlinks; candidate files must be
single-link regular files. Do not mount other shares into an admitted tree. Directory traversal
rejects device changes below the admitted root.

Exclusion and unsupported-harness decisions occur before filesystem access. Covered layouts are:

| Harness | Explicit root | Plain JSONL read |
| --- | --- | --- |
| Claude Code | `projects` directory | `<project>/<uuid>.jsonl`, `<project>/<uuid>/subagents/agent-<hex>.jsonl`. |
| Codex | Codex home | `sessions/YYYY/MM/DD/rollout-<timestamp>-<uuid>.jsonl` and `archived_sessions/rollout-<timestamp>-<uuid>.jsonl`. |
| Pi | Pi sessions directory | `<time>_<uuid>.jsonl` at the root, in project directories, and in a project's `subagents/` directory. Pi session versions 1–3 and legacy headers without a version. |

Roots that use custom layouts outside this table are not covered. The reader does not open a shared
archive, Codex's title index, companion metadata, database files, or SQLite sidecars; it stages no
copies. `UNSUPPORTED_FORMAT` covers known unsupported candidates such as compressed JSONL. Cursor's
transcript and companion metadata/database combination, Devin's `sessions.db` nodes, and OpenCode's
`opencode.db` or legacy stores are not handled by this usage reader. Droid's `usage` record in the
transcript fixture does not establish a native bucket definition or counter scope, so Droid is also
unsupported. These four agents report `UNSUPPORTED_HARNESS` without opening any path.

`complete` is true only when all requested sources have complete coverage for the supported scope.
A coverage row with diagnostics is incomplete even if it yielded some facts. Unsupported sources,
invalid counters, malformed or unfinished records, missing identity, unsafe paths and observed file
changes are explicit. Diagnostics contain codes, paths and line numbers, never transcript text or
raw parser errors. Facts contain selected native metadata only, not titles, prompts, tool payloads,
results, summaries, or prices. A missing bucket is `None`, distinct from a native zero; a clean
store with no eligible usage rows is not evidence that every request had zero usage.

## Interpreting facts

- `session` is the exact native identifier scoped by `Agent`. File names are never the ID fallback.
  Codex uses the thread ID if provided, not the root session ID. Claude subagent records use their
  `agentId`, not the containing session's ID. Pi uses the session header ID.
- `record_line` is the one-based physical JSONL line (blank and malformed lines count). Facts
  follow native line order **within a file**. There is no global chronological order across files.
  On a Codex line with both channels, `last_token_usage` precedes `total_token_usage` in the result.
- `timestamp_ms` is the native usage event time in Unix milliseconds. For Pi assistant messages it
  is the native request-start time if present; `record_timestamp_ms` separately preserves envelope
  time. Elsewhere the event and envelope times coincide when given. Neither mtime nor session
  activity supplies a missing event time. No timestamp or bucket is made up.
- `native_field` distinguishes the persisted channels. Claude assistant `message.usage` and Pi
  assistant, tool-result, explicit usage, compaction and branch-summary usage are incremental-shaped
  observations. An ID such as Claude's `message.id` or Pi's entry `id` is carried as `native_event_id`
  where present. The same native operation can be serialized more than once (e.g. split Claude
  messages), or copied across files/branches. Codex `last_token_usage` may be reported again in a
  token-count event; it is not guaranteed to be a fresh transaction. This API never deduplicates.
- Codex `total_token_usage` is `CUMULATIVE`. In Python, `counter_series` groups by `(session,
  source, counter_scope)`; `counter_scope` is `REPORTED_SESSION_IN_SOURCE`. A group identifies
  observations from one file, not a continuity guarantee or a reset epoch. No initial baseline is
  assumed. `WHOLE_SESSION` is reserved for native untimed whole-session totals; none of the covered
  fields is such a total. A missing time does not convert an incremental record into a lifetime total.
- `cwd`, `model`, `provider`, `effort` and `provider_effort` are optional native context. Codex turn
  settings describe the context at the observation, not the attribution of the cumulative total.
  Pi keeps configured thinking level (including when linked through a native parent entry) separate
  from provider-native thinking level, and prefers the native response model when present.
- Counters are not uniformly disjoint. Codex cached input is included in input and reasoning in
  output; Claude input excludes cache reads and writes. Claude cache-retention buckets split cache
  writes; Pi's 1h cache-write count is a subset of cache writes, and reasoning and image counts are
  subsets of output. Pi tracks cached input separately from `input`. Use native totals as reported;
  never reconstruct them by summing named buckets or add cumulative and incremental channels.

### Example for a daily consumer

In `native.json`, Codex thread `thread-X` reports cumulative input of 120 at line 3
(December 20, 23:59 UTC), 150 at line 7 (December 21, 00:01 UTC), and 8 at line 11
(00:02 UTC), all in one file. It also reports a separate native `last_token_usage` input of 12
at line 7. The reader yields precisely those raw facts, not increments of 120, 30 and 8. The first
observation has no baseline, and the decrease does not establish its cause. An archived file also
reports 120 for `thread-X`; it is a separate counter series, not a baseline or an additional charge.

## Conformance

`native.json` is synthetic. `files` maps relative fixture paths to JSONL row arrays or verbatim text;
`sources` lists admitted/refused scopes relative to the fixture root. `expect` matches an object
subset with exact array order and length, and `{home}` stands for the temporary root. The Rust and
Python conformance suites both run it. Rust's boundary tests additionally instrument native
filesystem entry points and test refusal, sidecars, links, an attempted path swap and unsupported
formats without touching any real store.
