# Slugline

Slugline is a multi-language library project. Language implementations live in language directories
(`rust/` and `python/` today); shared formats and conformance fixtures live in `spec/`. Swift
bindings are not built yet.

`python/` is a PyO3 (`abi3-py311`) + `maturin` binding over `rust/`, not a port: changes to `rust/`
must keep the Python checks green. Read `python/AGENTS.md` before changing Python code or tooling.

## Commands

- `just setup`: fetches dependencies, builds the Python extension, installs the Git hooks and runs
  `just doctor`, which reports missing tools and hooks.
- `just check`: runs `rust` checks (fmt, Clippy `-D warnings`, all tests with fixtures required,
  rustdoc) and `python` checks (`maturin develop --locked`, Ruff format/lint, strict mypy,
  `mypy.stubtest`, native Clippy `-D warnings`, pytest with fixtures required).
- `just check-secrets`: Betterleaks scan of tracked files and non-ignored untracked files in the
  working tree.
- `just check-package`: packages and verifies both the Rust crate and Python wheel.
- `just release <rust|python> --dry-run` previews a release; `just release all --dry-run` previews
  both, and without `--dry-run` confirms once, then releases each package with changes, rust first.
  That way needs a login that may push to `main`. Where `main` only takes pull requests, release one
  component at a time (`all` only previews there): on a new branch from `origin/main` with green CI,
  `just release <rust|python> prepare --dry-run`, then
  `just release <rust|python> prepare VERSION --yes`; merge that branch unchanged through a pull
  request, with nothing else merged in between; when CI is green on the merge commit, run
  `git fetch origin` in the same clone and
  `just release <rust|python> finalize TAG MERGE_SHA --prepared PREPARED_SHA --yes` (both full SHAs;
  preview with `--dry-run` in place of `--yes`). Finalize pushes the signed tag, which publishes.
  Release or tag only when the user asks for it or you are a maintainer allowed to release.

## Invariants

- Callers own the index, persistent cache and resume state. Keep the Codex `session_index.jsonl`
  memo and the Antigravity indexing memo for summaries and workspace mappings local to the reader.
  Invalidate each on a fingerprint change.
- Never silently drop coverage: return diagnostics and completeness on every result.
- Never open an agent's SQLite database directly; copy it with its sidecars into a private temporary
  snapshot first.
- Never write to an agent store. The library prints nothing.
- Apply the context's `Exclusions` during discovery, including archive probes and cache hits.
  Bind the same policy to the reader for parsing, drift checks and hashing. Recheck the key,
  source and dependencies of a supplied `RawSession` before use.
- The usage read opens nothing below a root without an `Admitted` entry from its own exclusion list.

## Conventions

- Tests use synthetic fixtures, never real transcripts, and override every store environment variable.
- Commits: `feat:`, `fix:` or `chore:`, no scope, one short clause, no body.
- Comments only for non-obvious invariants.
- Keep session plans, handoffs and run reports under ignored `.cache/` only.

## Design Decisions & Constraints

- **Indexer hooks without library state** include `Source::discover_with` and `Source::inventory`,
  both with an optional `&dyn DiscoveryLookup`. `inventory` returns structured omission matches.
  `DiscoveryLookup` also carries Antigravity parent links between processes: facts about one database
  state, never an exclusion verdict. Links that involve a hidden session are never handed out.
  `Source::content_hashes` batches SQLite row hashing. See the [Rust guide](rust/README.md).
- `Source::parse` accepts an optional `&mut dyn ParseObserver` and a `ResumeGuard` in `ParseOptions`.
  Verify prefixes and hash consumed bytes on the same open handle. `AppendObserver` checkpoints
  stop at the last newline. A header beyond a saved prefix can change earlier origins, so reject
  that resume before emission. Use whole reads for Antigravity indexing.
- **Entry merging and titles:** Adjacent `Kind::Tool` blocks in one message merge into a single
  `ToolCall` entry (`Searchable::Text`) to preserve stable entry IDs; all `Message` and `Meta`
  merges require exact `(kind, origin, subtype, automated)` equality. `derive_title` runs before
  session-level automated origin upgrades so automated/subagent sessions keep derived titles while
  `System`, `Peer`, `ToolResult`, and `command_output` entries never hijack titles.
- **Dependency discipline:** Keep `rust/Cargo.toml` free of CLI/search dependencies (`clap`, `regex`,
  `toml`). OpenCode placeholder titles use a hand-rolled ASCII-digit matcher instead of `regex`.
- **Stability and thread safety:** `Source: Send + Sync`. `Agent`, `Kind`, `EntryOrigin`, `Error`,
  `DiscoveryContext` and `ConversationLinks` are `#[non_exhaustive]`; unknown `EntryOrigin` values deserialize to
  `EntryOrigin::Unknown`. `SessionLookup` derives `Debug` and `Clone` only (it holds
  `Option<Arc<PrivateSnapshot>>`).
- **Python binding boundary:** `python/native/` wraps `rust/` via PyO3 (`abi3-py311`), keeping
  `rust/` free of Python/FFI dependencies. Native I/O and JSON serialization run with the GIL
  released (`py.detach`) inside `catch_unwind`. `RawSession` holds an opaque native handle to keep
  SQLite `PrivateSnapshot` temp dirs alive and is process-bound (not picklable).
- **Future language bindings:** Future `swift/` bindings (plus root `Package.swift` when Swift
  lands) must pass every fixture in `spec/fixtures/`.
