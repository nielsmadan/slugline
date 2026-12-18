# Slugline

Slugline is a stateless, read-only Rust library that discovers and parses the local session stores of
coding agents (Claude Code, Codex, Cursor, Devin, Droid, OpenCode, Pi) into one versioned model.

## Layout

- `rust/`: the `slugline` crate.
- `spec/`: shared conformance fixtures and their documentation.

## Design

- Stateless: no index, persistent cache or resume state lives in the crate; callers keep their own.
  The only memo is a Codex reader's parsed `session_index.jsonl`, reused while the file's
  fingerprint is unchanged and dropped with the reader.
- Versioned model: `SCHEMA_VERSION` is 1. Entries carry a fine-grained `EntryOrigin` and the
  backward-compatible `automated` flag.
- Never silently incomplete: every discovery, list, lookup and read reports diagnostics and
  completeness.
- Never opens an agent's live SQLite database; it reads private snapshots.
- The library writes nothing to stdout or stderr and never modifies an agent store.

## API

Build a `DiscoveryContext` from `resolve_roots(home, env)` and the current time, then call:

- `discover` / `discover_agent`: the sessions found, with diagnostics and `complete_agents`.
- `list_sessions`: every session's metadata, sorted by key. A session that cannot be read
  completely removes its agent from `complete_agents`.
- `find_session` / `read_session`: one session by `agent:id`, discovering only that agent. A missing
  session is authoritative only when the result is `complete`.
- `read_raw`: the full transcript of a discovered session.
- `read_from_offset`: the complete lines appended to a Claude, Codex, Droid or Pi transcript since a
  `TailCursor`, and the cursor to resume from. Pass the previous read's session as the seed. The
  cursor records the file's identity and a digest of the bytes before its offset, so a replaced or
  rewritten transcript fails with `ResumeRejected` instead of returning the wrong entries; read it
  again from `TailCursor::default()`.

The lower-level `sources` module exposes each agent's reader and the hooks callers use to keep their
own caches. `spec/README.md` documents the JSON model and the conformance fixtures.

## Checks

```sh
just check
```

`just check` runs formatting, Clippy (pedantic and nursery, warnings denied), all tests and rustdoc.
`just check-secrets` needs `gitleaks`.
