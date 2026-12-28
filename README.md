# Slugline

Slugline is a stateless, read-only library (Rust core with Python bindings) that discovers and
parses the local session stores of coding agents (Antigravity, Claude Code, Codex, Cursor, Devin,
Droid, OpenCode, Pi) into one versioned model.

[Slimetrail](https://github.com/nielsmadan/slimetrail) reads session stores through this library.

## Layout

- `rust/`: the `slugline` Rust crate.
- `python/`: the `slugline` Python package (PyO3 `abi3-py311` + `maturin` binding over `rust/`).
- `spec/`: shared conformance fixtures and their documentation.

## Design

- Callers own their index, persistent cache and resume state. Readers can reuse parsed Codex
  titles and Antigravity metadata while the source fingerprints match. Those in-memory
  caches expire with the reader.
- Versioned model: `SCHEMA_VERSION` is 1. Entries carry a fine-grained `EntryOrigin` and the
  backward-compatible `automated` flag.
- Never silently incomplete: every discovery, list, lookup and read reports diagnostics and
  completeness.
- Never opens an agent's live SQLite database; it reads private snapshots.
- The library writes nothing to stdout or stderr and never modifies an agent store.

## API

Build a `DiscoveryContext` from `resolve_roots(home, env)` and the current time, then call:

- `discover` / `discover_agent`: the sessions found, with diagnostics and `complete_agents`.
  An absent store contributes no sessions or diagnostic. An unreadable or invalid store makes its
  agent incomplete.
- `list_sessions`: every session's metadata, sorted by key. A session that cannot be read
  completely removes its agent from `complete_agents`.
- `find_session` / `read_session`: one session by `agent:id`, discovering only that agent. A missing
  session is authoritative only when the result is `complete`.
- `read_raw`: the full transcript of a discovered session.
- `read_from_offset`: the complete lines appended to an Antigravity, Claude, Codex, Droid or Pi
  transcript since a `TailCursor`, and the cursor to resume from. Pass the previous read's session
  as the seed. The returned cursor records the file identity and a digest of up to 4096 bytes
  immediately before the offset. At a nonzero offset, a change to either rejects the resume with
  `ResumeRejected`. Read the transcript again from an initial `TailCursor`.
  An Antigravity conversation with a native database is read in full by `read_raw` and has no next
  offset; a tail read of its exported transcript sees only that file.

In Rust, `locate_session` reads the files named after the session first and falls back to every file
only when none of them holds it. To exclude transcripts, load the version 1 JSON format shown below
with `Exclusions::load` or `Exclusions::parse` and attach it with
`DiscoveryContext::with_exclusions` before constructing readers. Use `read_from_offset_in` to apply
the same policy to byte tails.

High-level discovery and lookup report deliberate omissions as a `sessions_excluded` advisory.
Completeness applies to the selected scope. When discovery omits the requested session,
`read_session` returns no transcript and carries the lookup advisory. A blocked `read_raw` or
`read_from_offset_in` returns `Error::Excluded`.
The `sources` module exposes structured matches, streaming parsing and caller-owned checkpoints. Use
`with_indexing` to index whole Antigravity conversations. See the [Rust guide](rust/README.md)
for an example, matching rules and cache handling.

See [`python/README.md`](python/README.md) for Python usage and [`spec/README.md`](spec/README.md)
for the JSON model and conformance fixtures.

For native token observations, use the separate `slugline.usage.read_usage` Python API or
`slugline::usage::read_usage` in Rust. It requires explicit source admission before discovery and
returns raw usage facts plus coverage, not transcripts or daily totals. See the
[usage contract](spec/usage/README.md) for supported formats and counter semantics.

To keep the usage read from opening particular sessions or files, for example transcripts holding a
leaked credential, pass a list: `read_usage(sources, exclude_file=PATH)` in Python,
`read_usage_excluding(&sources, path)` in Rust. It is a strict JSON file with all three keys:

```json
{"version": 1, "sessions": ["claude:<full id>", "codex:<full id>"], "paths": ["/abs/file-or-folder"]}
```

A session id excludes every file or folder below a source root whose name contains it. A path covers
itself and everything under it, however it is spelled. Each skipped entry is reported as `EXCLUDED`
and the read is incomplete; a missing or invalid list raises before any store is opened.

Listing an Antigravity conversation ID also excludes descendants identified by the conversation
index or native metadata. The usage reader can inspect an unlisted child's metadata to make that
check. List Codex child threads, forks and copies separately. Passing the list to a usage call
applies it only to that call. See the [exclusion list contract](spec/usage/README.md#exclusion-list)
for the exact rules and limits.

## Checks

Run `just setup` once after cloning: it fetches the dependencies, builds the Python extension,
installs the Git hooks and runs `just doctor`, which names any missing tool.

```sh
just check
just check-package
```

`just check` runs both Rust checks (formatting, Clippy pedantic/nursery, all tests, rustdoc) and
Python checks (`maturin develop`, Ruff, strict mypy, `mypy.stubtest`, native Clippy, pytest).
`just check-secrets` needs Betterleaks 2.0.3. It scans tracked files and non-ignored untracked
files in the working tree offline, suppressing findings in its output. Run
`python3 rust/scripts/check_secrets.py staged` to scan the index or replace `staged` with
`history` to scan reachable Git history and notes. History scanning fails if Betterleaks
reports content skipped by its 128 MiB Git blob limit. Run the synthetic scanner tests with
`just -f rust/Justfile check-secret-scanner`; they require Betterleaks.
