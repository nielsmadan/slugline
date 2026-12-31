# Shared conformance fixtures

Portable, synthetic fixtures that every Slugline implementation must pass live under `spec/fixtures/`.
They cover all eight agents, entry origins, byte-offset tail reads and diagnostics. Keep fixture bytes
portable and never add real transcripts.

Rust runs them in `rust/tests/conformance.rs` and Python runs them in
`python/tests/test_conformance.py`. Every `.json` file in `spec/fixtures/` is executed and
the directory may hold nothing else. With `SLUGLINE_REQUIRE_FIXTURES=1` a missing directory fails
the run instead of skipping it.

The separate [native usage contract and shared fixture](usage/README.md) live under `spec/usage/`.

## Model

Results serialize as JSON with snake_case field names and enum values. `schema_version` is 1.

- `Session`: `key` (`{agent, id}`), `title`, `title_origin` (`native` or `derived`),
  `source_updated_at`, `cwd`, `branch`, `started_at`, `updated_at`, `parent`, `source`, `archived`.
  Timestamps are Unix milliseconds.
- `Entry`: `session`, `index`, `source_id`, `timestamp`, `timestamp_raw`, `role`, `kind`
  (`message`, `tool` or `meta`), `origin`, `subtype`, `tool_name`, `automated`, `text`,
  `searchable` (`text`, `tool_result` or `duplicate`).
- `Diagnostic`: `agent`, `source`, `code`, `message`.

Every discovery, listing, lookup and read reports its diagnostics and whether it is complete; an
incomplete result never looks like a complete one.

With Rust transcript exclusions, discovery and lookup report deliberate omissions through the
`sessions_excluded` advisory. Completeness covers the selected scope. When discovery omits the
requested session, `read_session` returns no transcript and carries the lookup advisory.
A blocked `read_raw`, `Source::parse` or `read_from_offset_in` returns `Error::Excluded`.
See the [matching rules](../rust/README.md#exclusions).

### Entry origins

`origin` says who produced an entry:

| Origin | Meaning |
| --- | --- |
| `human` | Text a person typed. |
| `assistant` | Model output, including reasoning. |
| `tool_call` | A tool invocation. |
| `tool_result` | A tool's output. |
| `system` | Harness-injected text: reminders, meta records, compaction summaries, task notifications, prompts of non-interactive runs. |
| `command` | A slash command (`subtype: "slash_command"`) or local command output (`subtype: "command_output"`). |
| `peer` | Text delivered by another session, channel or plugin. |
| `subagent` | A prompt to a subagent session. |
| `unknown` | None of the above. |

A reader maps an origin it does not know, or a missing `origin`, to `unknown`, so new origins can be
added within schema version 1.

User message text is split at wrapper tags that start a block (the start of the text, a line
outside a fenced code block, or right after another wrapper): `<system-reminder>` becomes a `meta`
`system` entry, `<local-command-stdout>`, `<local-command-stderr>`, `<bash-stdout>` and
`<bash-stderr>` become `meta` `command` entries, and adjacent `<command-name>`,
`<command-message>` and `<command-args>` become one `command` message. Unclosed tags, inline
mentions and fenced code stay literal `human` text. Tool results are never split. A Codex user
message that starts with `<environment_context>` or `<skill>` is one `meta` `system` entry with
that subtype, and Codex `agent_*` event text (such as `agent_reasoning`) is `assistant`. An
Antigravity `USER_INPUT` extracts `<USER_REQUEST>` as user text (splitting standard wrappers inside
it) and emits `<ADDITIONAL_METADATA>` and `<USER_SETTINGS_CHANGE>` blocks as automated `meta`
`system` entries while preserving any text outside those tags.
The metadata entries carry the inner text with subtypes `additional_metadata` and
`user_settings_change`. A bare native prompt keeps literal Antigravity tags typed by the user.
The standard wrapper rules still apply. Antigravity planner tool calls in a single response
merge into one `tool_call` entry.
`automated` is true for every `system`, `peer` and `subagent` entry and for command output, and for
every entry of a subagent or non-interactive session.

### Antigravity conversations

An Antigravity conversation with a native `conversations/<id>.db` is read from that database's
`steps` table, including a conversation whose exported transcripts were never written or were
removed. The native rows decide which steps exist, so steps missing from the exports are still read
and export records removed by `/rewind` are dropped. A matching export record (same step, type,
source, status and time, compared at the precision the export prints) supplies the context wrappers
of a `USER_INPUT` and the text of a step whose native payload is only partly decoded. When the
native time is more precise than the export's, the other export log must hold the same record. An
export prompt with no context wrappers that equals the native prompt needs no corroboration. A
non-`USER_INPUT` `RUNNING` step with no payload body, no extra payload fields, no error details and
no content in any matching export is treated as in-flight and complete. A step that cannot be
verified this way, conflicting export versions of one step, a gap in the native step indexes, or a
native step count below the summary's `step_count` makes the read incomplete. The diagnostic counts
the steps per reason. It names unknown step types, formats and statuses by number. For steps without
their body it names each distinct combination of step type, status and payload field numbers; for a
`USER_INPUT` without a prompt, each combination of status and body field numbers. Each list holds at
most eight distinct values and then how many more there were. Malformed lines in an export are
counted by reason, such as `invalid content` or `not a JSON object`.

A `USER_INPUT` whose body has no `user_response` (field 2) takes its prompt from the text of its
`items` (field 3, text in 3.1), joined in order. Outside status 5 this holds only when every item is
plain text; otherwise the prompt counts as missing.

Status 5 is `CLEARED`: Antigravity has removed the step's content from the database and kept its
type, status and metadata. It is not reported as malformed. The step is restored, and needs no
warning, when an export record with the same step, type, source and time is `DONE`, `ERROR` or
`CANCELED`, has text, tool calls or an error message, is not truncated, does not contradict what the
database still holds and is corroborated as above. Otherwise the step counts as content cleared by
Antigravity and the read is incomplete. So does a prompt with `items` that are not plain text. The
reader then emits an export record that meets the other conditions, finished or not, or else what
the database still holds, such as a prompt found in `items`. The names of the statuses come from
published copies of the protobuf schema, which also list 4 as `INVALID`; the reader treats every
status other than 2, 3, 5, 6 and 7 as unknown.

A native conversation is read whole: a resume guard is rejected and a byte offset is an invalid
argument. A native database that cannot be read falls back to the exported transcript with a
`source_unavailable` diagnostic; with no export the session is listed with no entries. The read asks
for a recheck only when the database could not be copied or its metadata could not be read, not when
it is not a regular file, not a database or has no `steps` table.

In the default mode, without a native database the reader uses the exported transcript. A record
with `truncated_fields` or a number of distinct steps different from the summary's `step_count`
makes the read incomplete.
Discovery reports a conversation file whose name is not a session id, and a legacy
`conversations/<id>.pb` or a non-regular `conversations/<id>.db` with no readable export, so the
store is not reported complete; when an export exists, the read reports the non-regular database.

The conversation index supplies `parent` from `conversation_summaries.parent_conversation_id` or
`conversation_parents.parent_id`. When the index has no parent, the reader uses protobuf field 6
of the `main` row in the child's `trajectory_metadata_blob`. This is the direct parent. Field 5
identifies the top-level conversation. Empty values, the conversation's own ID and invalid IDs
are ignored. A parent marks the conversation as a subagent.

A `paths` entry covers the named file or directory and everything under it. Listing a conversation
by path leaves its descendants elsewhere readable unless the list also covers them. Listing its
session ID under `sessions` excludes its descendants too. Discovery and reads check the parent chain
and field 5, so a listed top-level ID still covers a child when an intermediate database is missing.
The reader can inspect an unlisted child's metadata before deciding whether to read its steps or
export. A malformed trajectory needed for the parent reports `malformed_metadata`. If the reader
cannot check exclusions, it reports incomplete coverage and withholds the affected entries.

The working directory comes from the summary's `workspace_uris` (or its `conversations_fts`
metadata row), then the native trajectory metadata, then an exact conversation-ID `history.jsonl` or
`cache/last_conversations.json` mapping to a single workspace, then the nearest ancestor
conversation's. Mapping problems make the read incomplete only when the working directory falls back
to the mappings: malformed `history.jsonl` lines are skipped and counted, an incomplete last line
asks for a recheck, and an unreadable, oversized or malformed file is reported.

#### Antigravity indexing in Rust

`DiscoveryContext::with_indexing` adds summary-only conversations to discovery. The source for a
live conversation is the first available native database, legacy `.pb` file, export or summary row
in that order. The reader fingerprints local files and resolved metadata separately. A change to
an unrelated summary can leave the conversation's fingerprint intact.

An invalid session ID under `brain/` makes the inventory incomplete only when its
`.system_generated/logs/` directory holds a visible regular `transcript*.jsonl` file or cannot be
read.

Native steps still determine membership. A legacy `.pb` can identify the source while the entries
come from the exports. For a live legacy conversation, the reader
combines `transcript_full.jsonl` and `transcript.jsonl` by step index. An agreeing complete record
can supply a clipped step. A duplicate in one log, conflicting versions, unresolved clipping,
missing step count or incomplete coverage makes the read incomplete. In the merged exports,
steps with an index at or above the summary's `step_count` are dropped and reported as incomplete
coverage.

Indexing reads each conversation whole. `AppendObserver::finish` returns `None` for every
Antigravity conversation, including exports. A standalone byte tail still follows one export file.

## Fixture format

Each fixture is one JSON object:

| Field | Meaning |
| --- | --- |
| `schema_version` | The model version the expectations use (1). |
| `description` | What the fixture covers. |
| `now_ms` | The discovery context's current time and the `now_ms` of tail reads. |
| `mtime_ms` | The modification time given to every file and database the runner writes. |
| `files` | Optional. Path relative to the home directory → contents (see below). |
| `databases` | Optional. Path relative to the home directory → `{ "schema_sql": "...", "seed_sql": "..." }`. |
| `cases` | The operations to run, in order, against the same home directory. |

The runner creates an empty temporary home directory, writes `files`, then creates each database by
running `schema_sql` and then `seed_sql` (if present) on a new SQLite database, closes it and sets
the modification time of the database and any `-wal` or `-shm` file to `mtime_ms`. Store roots are
the defaults resolved from that home with an empty environment, for example
`.gemini/antigravity-cli`, `.claude/projects`, `.codex/sessions`, `.codex/session_index.jsonl`,
`.cursor/projects`, `.cursor/chats`, `.local/share/devin/cli/sessions.db`, `.factory/sessions`,
`.local/share/opencode/opencode.db` and `.pi/agent/sessions`.

A file's contents are either a string, written as UTF-8 exactly, or an array of lines, each
followed by `\n`. A string line is written verbatim; any other JSON value is written as compact JSON
(no insignificant whitespace, keys in fixture order, non-ASCII characters unescaped, `/` not
escaped). Value lines must be encoded byte-exactly, because fixtures assert `next_offset`.

### Cases

Every case has a unique `name` and an `op`:

| `op` | Fields | Actual value compared with `expect` |
| --- | --- | --- |
| `discover` | optional `agent` | `{sessions, diagnostics, advisories, complete_agents}` of discovering one agent or all; each session is `{key, source}`, sorted by key. |
| `list_sessions` | | The `SessionList`: `{schema_version, sessions, diagnostics, advisories, complete_agents}`, sessions sorted by key. |
| `read_session` | `key` (`agent:id`) | The `SessionRead`: `{transcript, diagnostics, advisories, complete}`; `transcript` is `null` when the session was not found, else `{schema_version, session, entries, diagnostics, complete, recheck, next_offset}`. |
| `tail_read` | `agent`, `path`, `steps` | Each step's `TailRead`: `{schema_version, session, entries, next_cursor, file_identity, diagnostics, complete, recheck}`. |

During discovery, listing and lookup, a not-found error for a transcript store root or store
database means that store contributes no sessions or diagnostic. This applies independently to
live stores and archives. A store path that is a dangling symlink or has the wrong type, and
other errors accessing or enumerating a store, still produce a diagnostic. The same applies
to failures accessing required transcripts or metadata below an existing store. If an agent's
stores are all absent, it appears in `complete_agents` and a lookup returns no session with
`complete: true`. Any other visible store for the agent can still supply sessions or diagnostics.
A visible OpenCode legacy store still produces `unsupported_legacy_store` when the current
database is absent.

`list_sessions` parses every discovered session; a session that fails to parse, parses incompletely
or reports `recheck` removes its agent from `complete_agents` and adds a diagnostic (`code`
`source_unavailable` or `session_changing` for those without their own). `read_session` discovers
only the key's agent; `complete` is false when that discovery or the transcript is incomplete or
the transcript reports `recheck` (which also adds a `session_changing` diagnostic), so a missing
session is authoritative only when `complete` is true.

A `tail_read` step reads `path` (relative to the home) with `read_from_offset`. Its fields:

| Field | Meaning |
| --- | --- |
| `replace` | Optional contents written over the file first (in place, so its identity is kept). |
| `append` | Optional contents appended next. Both set the file's modification time to `mtime_ms`. |
| `cursor` | Optional `{offset, line, index, malformed}` (unchecked, see below); by default the previous successful step's `next_cursor`, or all zeros. |
| `seed` | `"previous"` (default) uses the previous successful step's `session`; `null` passes none. A seed is ignored at offset 0. |
| `expect` | The expected `TailRead`. Successful steps of one case must report the same `file_identity`. |
| `error` | Instead of `expect`: the expected error code. |

Error codes: `invalid_argument`, `resume_rejected`, `offset_out_of_bounds`, `io`, `json`, `time`,
`sqlite`, `callback`. Offset reads reject Cursor, Devin, OpenCode and `.jsonl.zst` transcripts with
`invalid_argument` before touching the file, reject an offset that does not follow a newline with
`invalid_argument` and an offset past the end of the file with `offset_out_of_bounds`. A
`next_cursor` also carries `file_identity` (`{dev, ino}`) and `prefix_digest`, the lowercase hex
SHA-256 of the up to 4096 bytes before its offset. A read from a nonzero offset whose cursor has
them fails with `resume_rejected` when the file is another file or those bytes changed; a cursor
without them is not checked. An unterminated final line is left for the next read and sets
`recheck`, however old the file. One that is not valid JSON in a file that is not recent (modified
ten minutes or more before `now_ms`) also counts as malformed.

### Matching

`expect` is compared with the actual value's JSON:

- An object matches when every key in `expect` is present in the actual object and matches; other
  actual keys are ignored, so volatile fields such as `file_identity` and `entries[].session` are
  left out of the fixtures.
- An array matches element by element and must have the same length. Arrays under a
  `diagnostics` or `advisories` key match in any order.
- `{home}` in an expected string stands for the absolute home directory.
- Other values must be equal; `null` must be present as `null`.
