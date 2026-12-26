# Slugline

Slugline is a multi-language library project. Language implementations live in language directories
(`rust/` and `python/` today); shared formats and conformance fixtures live in `spec/`. Swift
bindings are not built yet.

`python/` is a PyO3 (`abi3-py311`) + `maturin` binding over `rust/`, not a port: changes to `rust/`
must keep the Python checks green. Read `python/AGENTS.md` before changing Python code or tooling.

## Commands

- `just check`: runs `rust` checks (fmt, Clippy `-D warnings`, all tests with fixtures required,
  rustdoc) and `python` checks (`maturin develop --locked`, Ruff format/lint, strict mypy,
  `mypy.stubtest`, native Clippy `-D warnings`, pytest with fixtures required).
- `just check-secrets`: Betterleaks scan of tracked files and non-ignored untracked files in the
  working tree.
- `just check-package`: packages and verifies both the Rust crate and Python wheel.
- `just release <rust|python> --dry-run` previews a release; `just release all --dry-run` previews
  both, and without `--dry-run` confirms once, then releases each package with changes, rust first.
  Never release, tag or push unless asked.

## Invariants

- The core is stateless: no index, persistent cache or resume state. The only memo is a Codex
  reader's `session_index.jsonl`, keyed by its fingerprint and dropped with the reader.
- Never silently drop coverage: return diagnostics and completeness on every result.
- Never open an agent's SQLite database directly; copy it with its sidecars into a private temporary
  snapshot first.
- Never write to an agent store. The library prints nothing.
- The usage read opens nothing below a root without an `Admitted` entry from its exclusion list.
  Discovery and transcript reads ignore the list.

## Conventions

- Tests use synthetic fixtures, never real transcripts, and override every store environment variable.
- Commits: `feat:`, `fix:` or `chore:`, no scope, one short clause, no body.
- Comments only for non-obvious invariants.
- Keep session plans, handoffs and run reports under ignored `.cache/` only.

## Design Decisions & Constraints

- **Indexer hooks without library state:** `Source::discover_with` accepts an optional
  `&dyn DiscoveryLookup`, `Source::parse` accepts an optional `&mut dyn ParseObserver` and
  `ResumeGuard` (verifying prefixes and hashing consumed bytes on the same open file handle in one
  pass), and `Source::content_hashes` batches SQLite row hashing. Downstream indexers such as
  `slimetrail` own all cache and append state through these hooks.
- **Entry merging and titles:** Adjacent `Kind::Tool` blocks in one message merge into a single
  `ToolCall` entry (`Searchable::Text`) to preserve stable entry IDs; all `Message` and `Meta`
  merges require exact `(kind, origin, subtype, automated)` equality. `derive_title` runs before
  session-level automated origin upgrades so automated/subagent sessions keep derived titles while
  `System`, `Peer`, `ToolResult`, and `command_output` entries never hijack titles.
- **Dependency discipline:** Keep `rust/Cargo.toml` free of CLI/search dependencies (`clap`, `regex`,
  `toml`). OpenCode placeholder titles use a hand-rolled ASCII-digit matcher instead of `regex`.
- **Stability and thread safety:** `Source: Send + Sync`. `Agent`, `Kind`, `EntryOrigin`, `Error`,
  and `DiscoveryContext` are `#[non_exhaustive]`; unknown `EntryOrigin` values deserialize to
  `EntryOrigin::Unknown`. `SessionLookup` derives `Debug` and `Clone` only (it holds
  `Option<Arc<PrivateSnapshot>>`).
- **Python binding boundary:** `python/native/` wraps `rust/` via PyO3 (`abi3-py311`), keeping
  `rust/` free of Python/FFI dependencies. Native I/O and JSON serialization run with the GIL
  released (`py.detach`) inside `catch_unwind`. `RawSession` holds an opaque native handle to keep
  SQLite `PrivateSnapshot` temp dirs alive and is process-bound (not picklable).
- **Future language bindings:** Future `swift/` bindings (plus root `Package.swift` when Swift
  lands) must pass every fixture in `spec/fixtures/`.
