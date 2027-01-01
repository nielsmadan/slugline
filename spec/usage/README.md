# Native token observations

Python: `slugline.usage.read_usage(Iterable[UsageSource]) -> UsageRead`. Rust:
`slugline::usage::read_usage(&[UsageSource]) -> UsageRead`. Each result carries facts and coverage
per requested source, in source request order. The library does not choose roots, aggregate, price,
filter dates, or join sessions.

## Admission and coverage

Each source specifies an agent, an absolute physical root, and one of three required admissions:

| Admission | Meaning |
| --- | --- |
| `EXCLUSIVE` | Trusted configuration established that the entire root is free of excluded lineage, including copies, forks and inherited content, apart from what the call's [exclusion list](#exclusion-list) covers. |
| `EXCLUDED` | The caller excluded the root. |
| `MIXED_OR_UNKNOWN` | The caller could not establish safe lineage for the whole root before reading. |

Use physical paths from trusted configuration, not symlink aliases, volume aliases, paths supplied by
a transcript, or arbitrary parent directories. The attestation must cover the real filesystem scope,
including any alternate names and writers that can move records into the scope during a read. The
reader does not authenticate that attestation. If provenance can only be established by opening
records, refuse the **entire harness home** as `MIXED_OR_UNKNOWN`, including metadata, archives
and child stores; do not try to admit particular files or subdirectories in that home.

Submit related requests together. If any declaration is `EXCLUDED` or `MIXED_OR_UNKNOWN`, the
whole batch yields no facts. Every `EXCLUSIVE` input in it reports `CONFLICTING_ADMISSION`.
Distinct paths can address the same storage without symlinks, and the reader does not resolve,
stat, or open refused paths to prove separation. **An exclusive-only call cannot detect omitted
refused homes.** Splitting a batch is not evidence of separation. Use an exclusive-only call only
when trusted provenance already establishes which physical roots are safe.

For eligible exclusive inputs in one batch, the reader compares device and inode identities from
held root and parent directory descriptors before discovery. If two inputs point to the same
physical root or one appears in the other's ancestry, both report `CONFLICTING_ADMISSION` and
neither is scanned. Disjoint admitted inputs can still yield facts. This check is not a substitute
for provenance covering mount aliases and shared or copied content.

There is no ambient home, environment or transcript-based root lookup. Root and child components
are opened without following symlinks; candidate files must be single-link regular files. Do not
mount other shares into an admitted tree. Directory traversal rejects device changes below the
admitted root.

Admission refusals and unsupported-harness decisions occur before filesystem access. Covered
layouts are:

| Harness | Explicit root | Plain JSONL read |
| --- | --- | --- |
| Antigravity | Antigravity CLI app data directory | `brain/<uuid>/.system_generated/logs/transcript_full.jsonl` (falling back to `transcript.jsonl`). |
| Claude Code | `projects` directory | `<project>/<uuid>.jsonl`, `<project>/<uuid>/subagents/agent-<hex>.jsonl`, `<project>/<uuid>/subagents/workflows/<run>/agent-*.jsonl`, and `<project>/<uuid>/subagents/workflows/step.jsonl`. |
| Codex | Codex home | `sessions/YYYY/MM/DD/rollout-<timestamp>-<uuid>.jsonl`, `sessions/worker-<id>/YYYY/MM/DD/rollout-<timestamp>-<uuid>.jsonl`, `archived_sessions/rollout-<timestamp>-<uuid>.jsonl`, and `archived_sessions/worker-<id>/rollout-<timestamp>-<uuid>.jsonl`. A worker ID is exactly 32 lowercase hexadecimal characters; only one worker level directly under either store is read. |
| Pi | Pi sessions directory | `<time>_<uuid>.jsonl` at the root, in project directories, and in a project's `subagents/` directory. Pi session versions 1–3 and legacy headers without a version. |

Roots that use custom layouts outside this table are not covered. A Claude or Pi root that has
entries but no session file and no project directory (a name starting with `-` for Claude, wrapped
in `--` for Pi) reports `SOURCE_UNAVAILABLE` on the root, as a Claude home or a Pi agent directory
passed in place of its session store does. An empty root is complete, hidden entries aside. Session
files count by name even when excluded. The root is not reported when a direct child of it is
excluded, or when part of it already reports `SOURCE_UNAVAILABLE`.

For Antigravity, the reader checks `conversation_summaries.db` and `conversations/<uuid>.db` for
parent links. It admits the database and sidecars before copying the database and any WAL into a
private temporary directory. It queries only the copy. Missing databases are normal for export-only
conversations. Without exclusions, unavailable metadata leaves the facts and coverage intact.

`UNSUPPORTED_FORMAT` covers known unsupported candidates
such as compressed JSONL and unrecognized JSONL below Claude's `subagents/`. Claude workflow run
journals (`journal.jsonl`) are skipped. Cursor's transcript and companion metadata/database
combination, Devin's `sessions.db` nodes, and OpenCode's `opencode.db` or legacy stores are not handled
by this usage reader. Droid's `usage` record in the
transcript fixture does not establish a native bucket definition or counter scope, so Droid is also
unsupported. These four agents report `UNSUPPORTED_HARNESS` without opening any path.

`complete` is true only when all requested sources have complete coverage for the supported scope.
A coverage row with diagnostics is incomplete even if it yielded some facts. Unsupported sources,
invalid counters, malformed records, oversized lines, missing identity, unsafe paths and observed
file changes are explicit. Diagnostics contain codes, paths, line numbers and an optional
`record_timestamp_ms` (Unix milliseconds, with the same meaning as `UsageFact.record_timestamp_ms`),
never transcript text or raw parser errors. `record_timestamp_ms` is set only when the gap is
confined to that one record and the record's own timestamp parses; a consumer can read a timed
diagnostic as affecting only that record. It is `None` everywhere else: source- or file-level
diagnostics, malformed or incomplete records, diagnostics that discard the whole file (such as
`UNSUPPORTED_FORMAT` from a second session ID or an unknown Pi version), and any other diagnostic
whose effect reaches beyond the record. An assistant record with absent or null `usage` reports
`MISSING_USAGE` and emits no fact. An Antigravity `PLANNER_RESPONSE` record with none of
`input_tokens`, `output_tokens` and `cache_read_tokens`, and also no `step_index`, `created_at` or
`model`, is passed over without a fact or diagnostic; if any of `step_index`, `created_at` or
`model` is present (non-null), it reports `MISSING_USAGE`. A present non-null value of the wrong shape, invalid bucket, or
no recognized count reports `INVALID_USAGE`; valid counts in a partially malformed object are kept.
Both codes make the source incomplete. A missing bucket in a recognized object is `None`, distinct
from a native zero. Facts carry selected metadata, not titles, prompts, tool payloads, results,
summaries, or prices.

For each JSONL file, the reader uses its size at opening and processes only newline-terminated
records within that prefix. An unfinished final line is ignored. Growth alone adds no diagnostic.
The reader discards a file with `SOURCE_CHANGED` if its name no longer refers to the same
single-link inode, its size shrank, its timestamps changed at the same size, or its opening
prefix samples differ after growth. The samples cover the first and last 4 KiB of the opening
prefix. A rewrite between those samples can escape detection when accompanied by growth.

## Exclusion list

Python: `read_usage(sources, exclude_file=PATH)` and
`read_usage_with_exclusions(sources, exclude_file) -> UsageExclusionRead`. Rust:
`slugline::usage::read_usage_excluding(&sources, path) -> Result<UsageRead>` and
`slugline::usage::read_usage_with_exclusions(&sources, path) -> Result<UsageExclusionRead>`. The
reader never opens what the list names, for files that must stay unread, such as a transcript
holding a leaked credential.

`UsageExclusionRead` keeps `read` (`UsageRead`) separate from `matches` (`ExclusionMatches`) and
`unmatched` so serialized `UsageRead` results never include exclusion list entries by default.
`matches.entries` holds the entries that matched, `matches.left_out` reports whether anything was
omitted, and `matches.folders` reports whether a directory was skipped. `unmatched` holds the entries that matched nothing (`None` when the batch was refused by
admission without inspecting listed paths on disk). `unmatched` is conclusive only when every
source was scanned without skipping directories (`!matches.folders`) or hitting a scan-limiting
diagnostic (note that `EXCLUDED` itself makes `read.complete` false, while a skipped folder or an
unreadable/conflicting source can leave entries unvisited).

```json
{"version": 1, "sessions": ["claude:<full id>", "codex:<full id>"], "paths": ["/abs/file-or-folder"]}
```

The file is strict JSON with exactly these three keys; either array may be empty.

- `version` is the integer `1`.
- Each `sessions` entry is `agent:id`, with a known agent (`antigravity`, `claude`, `codex`,
  `cursor`, `devin`, `droid`, `opencode` or `pi`) and a non-empty id of ASCII letters, digits, `-`
  and `_`. A `devin` id may also be `<id>/<agent>`, which matches no file, since no name holds a
  `/`. An id is not a file name, so it has no ending.
- Each `paths` entry is absolute.

A missing or unreadable list, bad JSON, an unknown or repeated key, an unknown version or agent, or
an entry that breaks these rules fails before any store is opened. Rust returns `Error::Io` or
`Error::InvalidArgument`; Python raises `IoError` or `InvalidArgumentError`. The message for an
invalid list does not quote it. A listed path that does not exist is not an error. One that cannot be
checked, for example because a parent denies permission, is, and the error names that path.

### Matching

Nothing is opened to match.

- A session id excludes every file or folder below a root whose name contains it, ignoring ASCII
  case. It applies in every root, whatever its agent prefix. This covers archived copies and a Claude
  session's subagent folder.
- A path covers itself and everything under it, up to a whole root. It is compared as written, with
  its symlinks resolved, and by file identity (device and inode), so a symlink, another letter case,
  another mount point of the same folder, the macOS `/System/Volumes/Data` spelling or a hard link
  does not get past it. A trailing slash changes nothing. Either Codex rollout spelling (`.jsonl`
  or `.jsonl.zst`) covers both.

Each skipped file or folder is reported as an `EXCLUDED` diagnostic with its path, and the read is
not `complete`. A skipped folder is reported once and its contents are not listed. Nothing from a
skipped entry appears in the result. An excluded Antigravity `transcript_full.jsonl` does not fall
back to `transcript.jsonl`, and neither does a listed one that is already gone. A missing path with
`..` is tried both as written and with symlinks resolved first.

For Antigravity, a `paths` entry covers the named file or directory and everything under it.
Listing a conversation's transcript or `brain/<id>/` directory leaves its descendants elsewhere
readable unless the list also covers them. Listing the conversation ID under `sessions` excludes
its descendants too. The reader can inspect the child's metadata to check the direct parent chain
and the top-level ID before opening its transcript.
Each descendant excluded by an ancestor's ID produces an `EXCLUDED` diagnostic with no path or
line number.
If the reader needs a listed ancestor's database to check the chain, it withholds the descendant's
facts and reports `EXCLUDED` with the database path.
If the reader cannot check ancestry, it withholds the affected facts and marks coverage incomplete.
Unreadable databases, malformed metadata, unsafe paths and changes during the copy report
`SOURCE_UNAVAILABLE`, `MALFORMED_RECORD`, `UNSAFE_PATH` and `SOURCE_CHANGED`, respectively.

This differs from the `EXCLUDED` admission, which refuses the whole batch and names no path. A
listed root skips only itself, is named in its diagnostic and takes no part in the overlap check. A
batch refused for its admissions still reads and validates the list but looks at no listed path.

### Limits

- Ids are matched against names and Antigravity ancestry. A session whose files are not named after its
  id needs a `paths` entry; the `source` of its facts shows the file.
- Forks, resumes, copies under other names and Pi subagent sessions, which
  have their own ids, need their own entries.
- Listing a Codex root session leaves its child threads readable: their files carry the child's id,
  and a child can hold its parent's text. List the children too.
- Listing `<uuid>.jsonl` by path leaves `<uuid>/subagents/` readable. List the id, or both paths.
- Listing only an Antigravity `transcript.jsonl` leaves `transcript_full.jsonl` readable. List the id
  or the conversation folder.
- A path entry does not follow a file or folder that has moved since it was written, as Codex moves
  a rollout when it archives a session. List the id.
- A listed file that is already gone has no identity, so only its spelling can match. Another letter
  case or a symlink to it does not.
- A source root's own name is not matched against ids. List the root by path.
- Symlinks inside a listed folder are not followed. List their targets too.
- A short or partial id matches more names than intended. A misspelled id or path matches nothing;
  `read_usage` / `read_usage_excluding` does not report it, while `read_usage_with_exclusions`
  returns it in `unmatched`.
- A copy of an excluded file, or a separate mount of only part of an excluded folder, has neither its
  path nor its identity.
- File identity is recorded when the list is loaded. Do not move or rewrite listed files while a read
  is running.
- In Python, only the usage readers (`read_usage` and `read_usage_with_exclusions`) take
  `exclude_file`; in Rust, transcript reads apply the same exclusion list through
  `DiscoveryContext::with_exclusions`.

## Interpreting facts

- `session` is the exact native identifier scoped by `Agent`. File names are never the ID fallback.
  Codex uses the thread ID if provided, not the root session ID. Claude subagent records use their
  `agentId`, not the containing session's ID. Pi uses the session header ID. Antigravity JSONL
  records do not repeat the conversation UUID per line, so its canonical session ID is the `<uuid>`
  directory under `brain/<uuid>/`.
- `parent` is an optional `SessionKey` naming the session that spawned this session. A session is
  never its own parent, and a missing or empty value is `null` with no diagnostic:
  - Claude: on a child record (`subagents/` or `isSidechain: true`), that record's `sessionId` —
    the containing top-level session, not necessarily the direct parent for nested subagents.
  - Codex: from the child's own first `session_meta`, `parent_thread_id`, falling back to
    `source.subagent.thread_spawn.parent_thread_id` — the direct parent. `forked_from_id` and
    `session_id` are never used (a fork is not a subagent), and inherited parent context in a
    paginated rollout does not change it.
  - Pi: `parentSessionId` from the session header, only when the file is marked as a subagent
    (`isSubagent: true` or placed in a `subagents/` directory, which only decides whether the
    header's value counts) — the direct parent. `parentSession` is never used (it marks a fork).
  - Antigravity: the conversation index wins. The reader checks
    `conversation_summaries.parent_conversation_id` and `conversation_parents.parent_id` in order,
    then field 6 of the `main` row in the child's `trajectory_metadata_blob`. This is the direct
    parent. Invalid conversation IDs are ignored.
- `root_session` is an optional `SessionKey` naming the top-level session a subagent belongs to.
  A session is never its own `root_session`, and a missing
  or empty value is `null` with no diagnostic:
  - Claude: the same value as `parent` (the child record's `sessionId`).
  - Codex: `session_id` of the child's own first `session_meta`, only when that record marks a
    subagent (`source.subagent` is present and non-null, or `parent_thread_id` is a non-empty
    string at top level or under `source.subagent.thread_spawn`). Holds the root thread ID even for
    a nested subagent whose `parent` is an intermediate thread. `null` when the record does not
    mark a subagent (including forks and resumes), when `session_id` is absent (never guessed from
    `parent`), or when it equals the session's own ID.
  - Antigravity: field 5 of the same row identifies the top-level conversation even if an
    intermediate session has no usage. Empty, invalid and self-referencing IDs are ignored.
  - Pi: always `null`.
- `record_line` is the one-based physical JSONL line (blank and malformed lines count). Facts
  follow native line order **within a file**. There is no global chronological order across files.
  On a Codex line with both channels, `last_token_usage` precedes `total_token_usage` in the result.
- `timestamp_ms` is the native usage event time in Unix milliseconds. For Pi assistant messages it
  is the native request-start time if present; `record_timestamp_ms` separately preserves envelope
  time. Elsewhere the event and envelope times coincide when given. Neither mtime nor session
  activity supplies a missing event time. No timestamp or bucket is made up.
- `native_field` distinguishes the persisted channels. Antigravity `PLANNER_RESPONSE`
  (`antigravity_planner_response_usage`) and `CHECKPOINT` (`antigravity_checkpoint_usage`), Claude
  assistant `message.usage`, and Pi assistant, tool-result, explicit usage, compaction and
  branch-summary usage are incremental-shaped observations. An ID such as Antigravity's
  `step_index`, Claude's `message.id` or Pi's entry `id` is carried as `native_event_id` where
  present. Claude can write separate assistant blocks for one response with the same
  `message.id` and repeated or differing `message.usage` observations. Treat each as a raw block,
  not as an independent request to sum. Copies across files/branches may repeat it again.
  Codex `last_token_usage` can likewise repeat across token-count events. The reader keeps all
  observations and does not choose which to count.
- Codex `total_token_usage` is `CUMULATIVE`. In Python, `counter_series` groups by `(session,
  source, counter_scope)`; `counter_scope` is `REPORTED_SESSION_IN_SOURCE`. A group identifies
  observations from one file, not a continuity guarantee or a reset epoch. No initial baseline is
  assumed. `WHOLE_SESSION` is reserved for native untimed whole-session totals; none of the covered
  fields is such a total. A missing time does not convert an incremental record into a lifetime total.
- Paginated Codex subagent rollouts declare `subagent_history_start_ordinal` in their first
  `session_meta` payload, and carry a top-level `ordinal` on each rollout line. Lines with an
  `ordinal` below that start ordinal are inherited parent context: the reader emits no usage facts
  from them, does not check their session IDs against the child's, and does not apply their
  `session_meta` or `turn_context` settings (`cwd`, `provider`, `model`, `effort`) to the child's
  records. Lines with an `ordinal` at or above the start ordinal are read as the child's own
  records, so a second session ID there still discards the file with `UNSUPPORTED_FORMAT`. If
  `subagent_history_start_ordinal` is present, non-null, and not a non-negative integer, or if a
  subsequent `session_meta`, `turn_context`, or `token_count` line with non-null `info` lacks a usable
  non-negative integer `ordinal`, the reader does not guess: it discards the file with
  `UNSUPPORTED_FORMAT` (`record_timestamp_ms: None`), reports no facts from it, and marks coverage
  incomplete. Files whose first `session_meta` declares no start ordinal behave unchanged. In Codex,
  paginated subagent creation strips inherited `token_count` events from a paginated parent so the
  child's `total_token_usage` normally starts from zero, while `InitialHistory::Forked` still seeds
  `total_token_usage` from the last retained `token_count` event if any is present; consistent with
  the cumulative rule above, Slugline assumes no initial baseline for a child's `total_token_usage`.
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
`sources` lists one batch relative to the fixture root; `refused_sources` is a second batch with
refusal declarations. `expect` and `expect_refused` match object subsets with exact array order
and length; `{home}` stands for the temporary root. Both Rust and Python run the fixture.
Rust's boundary tests record native filesystem access and cover both directions of parent/child
and macOS Data volume alias overlap, sidecars, links, a path swap, and unsupported formats. All
content used by these tests is synthetic.

`exclusions.json` is the synthetic fixture for the exclusion list. `files` and `links` build the
stores (`links` maps a symlink to its target), `sources` lists the batch and `readable` the files an
empty list reads. Each `valid` case gives a `list`, with `{home}` standing for the temporary root,
and the paths it must report as `excluded`. A case's optional `unread` names files that are skipped
without a diagnostic of their own; every other readable file is still read. A case's optional
`unmatched` lists the normalized entries expected in `UsageExclusionRead.unmatched` (defaulting to
none). Each `invalid` case is the raw text of a list that must be refused. Rust and Python run all
of them.
