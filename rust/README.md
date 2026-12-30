# slugline

Stateless, read-only parsers for local coding-agent session stores. See the
[repository README](https://github.com/nielsmadan/slugline#readme) for the design and checks.

[Read and index a session](#read-and-index-a-session) · [Exclusions](#exclusions) ·
[Cache reuse](#cache-reuse) · [Append checkpoints](#append-checkpoints)

## Read and index a session

This example uses `slugline` and `tempfile`. It looks up a Pi session in a synthetic home, then
uses the same exclusion list to discover and parse it for indexing. The second parse resumes
from the first checkpoint.

```rust
use slugline::sources::{
    AppendObserver, AppendState, ParseOptions, ParsedSession, PrefixCheck, Source, source_for,
};
use slugline::{
    DiscoveryContext, Entry, Exclusions, RawSession, Result, SessionKey, locate_session,
    read_raw, resolve_roots,
};
use std::collections::BTreeMap;

fn capture(
    source: &dyn Source,
    raw: &RawSession,
    previous: Option<&AppendState>,
    check: PrefixCheck,
    emit: &mut dyn FnMut(Entry) -> Result<()>,
) -> Result<(ParsedSession, Option<AppendState>)> {
    let options = previous.map_or_else(ParseOptions::default, AppendState::options);
    let mut observer = previous.map_or_else(AppendObserver::default, |state| {
        AppendObserver::resume(state, check)
    });
    let parsed = source.parse(raw, &options, Some(&mut observer), emit)?;
    let next = observer.finish(&parsed);
    Ok((parsed, next))
}

fn main() -> Result<()> {
    let home = tempfile::tempdir().unwrap();
    let roots = resolve_roots(home.path(), &BTreeMap::new())?;
    std::fs::create_dir_all(&roots.pi_sessions).unwrap();
    let path = roots.pi_sessions.join("session.jsonl");
    std::fs::write(&path, "{\"type\":\"session\",\"id\":\"example\"}\n").unwrap();
    let list = home.path().join("list.json");
    std::fs::write(&list, r#"{"version":1,"sessions":["codex:hidden"],"paths":[]}"#).unwrap();

    let ctx = DiscoveryContext::new(roots, 1_800_000_000_000)
        .with_exclusions(Exclusions::load(&list)?);
    let key: SessionKey = "pi:example".parse()?;
    let found = locate_session(&ctx, &key)?;
    if let Some(raw) = &found.raw {
        let transcript = read_raw(&ctx, raw)?;
        assert_eq!(transcript.session.key, key);
    }

    let ctx = ctx.with_indexing();
    let source = source_for(&ctx, key.agent).unwrap();
    let inventory = source.inventory(&ctx, None, Some(&key))?;
    let raw = inventory.discovery.sessions.iter().find(|raw| raw.key == key).unwrap();
    let (first, state) = capture(source.as_ref(), raw, None, PrefixCheck::Whole, &mut |_| Ok(()))?;
    let (again, next) = capture(
        source.as_ref(), raw, state.as_ref(), PrefixCheck::Ends, &mut |_| Ok(()),
    )?;
    assert_eq!(first, again);
    assert_eq!(state, next);
    Ok(())
}
```

Use `discover` for all agents or `discover_agent` for one. `locate_session` returns the exact key
when found. For JSONL agents it reads the files whose names contain the ID and picks among those,
a live file before an archived one. It reads every header only when none of them is the session.
A copy under another name can therefore go unnoticed: `find_session` can return a newer or live
renamed file where `locate_session` returns the named one. `Source::inventory` with a key also
tries the files that the supplied `DiscoveryLookup` already knows as that session.
Check `complete`, diagnostics and advisories before treating an absent key as missing.

Construct `DiscoveryContext` with `new` and build readers from that context. Rebuild the reader
when the policy changes. `Devin::new` and `Opencode::new` now clone the context. Call them outside
`const` contexts.

## Exclusions

`Exclusions::load` reads a strict JSON object with exactly three keys. Set `version` to 1 and
provide `sessions` and `paths` arrays. Use `Exclusions::parse` for JSON bytes or
`Exclusions::new` for session keys and paths. Attach the list with `with_exclusions` before
discovery. Use `read_from_offset_in` for a byte tail under that policy.
The [native usage API](https://github.com/nielsmadan/slugline/blob/main/spec/usage/README.md#exclusion-list)
shares the same exclusion list parser, path resolution and matching implementation, with its own
coverage reporting and cross-agent name matching.

- Use full `agent:id` keys. IDs contain ASCII letters, digits, `-` and `_`. A Devin child uses
  `devin:parent/agent`. Listing the parent covers its children. Listing a child leaves the main
  chain and visible siblings available.
- Listing an Antigravity session ID also covers descendants. The reader checks the parent chain
  and the top-level ID in the child's metadata before reading its transcript. Use a session ID
  to exclude a family. A path can hide one conversation's files or a source of shared metadata.
- An ID matches ignoring ASCII case anywhere in a file or directory name below any store directory
  or archive. The agent prefix scopes exact session and database matches (also ignoring ASCII case).
- List absolute paths without NUL bytes to cover a file or directory and its descendants. Existing
  symlinks resolve on both sides, trailing slashes are normalized, and the macOS
  `/System/Volumes/Data` prefix is stripped. A listed symlink covers its own path and the target it
  had when the list was loaded. A missing path is allowed; missing paths with `..` are resolved
  both with symlinks followed first and lexically. A listed path that cannot be checked (for
  example because a parent directory denies permission) fails closed with `Error::Io`. File
  identity (device and inode) is recorded when a list is loaded, so hard links and renamed folders
  stay excluded during the read. Either Codex rollout path covers both `.jsonl` and `.jsonl.zst`.
- List both key and path to keep a renamed transcript closed. An unlisted filename can require a
  header read to identify the session. With only the ID listed, a file whose name lacks it is read
  again each time the file changes, such as when it grows. List moved files, copies, forks and
  Codex child threads separately when their names lack the listed ID.
- A listed companion can hide the session even when the file is absent. Examples include Droid
  settings, Cursor chat metadata and Antigravity annotations or either export. Shared archive
  probes check possible Droid, Cursor and Antigravity companions before identifying the format.
  A listed folder of the Antigravity store covers its live conversations. An archived copy stays
  available unless the list names the copy, its ID or one of its companion files.
- Listing a database or any of its `-wal`, `-shm` or `-journal` paths prevents its snapshot.
  An unlisted shared database can be copied in full to a private directory. Queries filter
  excluded session payloads before loading or hashing them. Shared Codex titles and Antigravity
  history can be read and filtered by ID. Listing a shared metadata file removes that source
  of metadata from the read.

High-level discovery and lookup add a `sessions_excluded` advisory for intentional omissions.
Completeness covers the selected scope. When discovery omits the requested session, `read_session`
returns no transcript and carries the lookup advisory. A blocked `read_raw`, `Source::parse`
or `read_from_offset_in` returns `Error::Excluded` with the matching entries.

`Source::inventory` returns `discovery` and `matches` of type `ExclusionMatches` for that operation.
Pass `None` for the key to scan the agent or `Some(&key)` to return only that session.
`matches.entries` holds the deduplicated matches, `left_out` signals an omission and `folders`
signals a skipped directory.
Use `Exclusions::union` and `without` to report unmatched entries for stores actually visited.
A skipped folder can contain further matches.
For usage reads, `usage::read_usage_with_exclusions` returns `UsageExclusionRead` (`read`,
`matches: ExclusionMatches`, and `unmatched: Option<Exclusions>`), keeping list entries out of
serialized `UsageRead` results; `unmatched` is `None` on an admission-refused batch and is
conclusive only when every source was scanned without skipping directories (`!matches.folders`) or
hitting a scan-limiting diagnostic.

## Cache reuse

Use `with_indexing` to index whole Antigravity conversations, including summary-only inventory
and reconciliation of both legacy exports. See the
[conversation rules](https://github.com/nielsmadan/slugline/blob/main/spec/README.md#antigravity-conversations).
Use `source_for_in` or `registry_in` with a private `0700` staging directory for SQLite snapshots.
Sessions can share a snapshot. Keep the directory until the last handle is dropped.

Antigravity discovery without exclusions resolves native parents during parsing. With exclusions,
it can snapshot each unlisted conversation database during discovery to check ancestry. Reuse the
same reader for repeated searches. It retains the links it read while each database and its sidecars
have the same fingerprint. Each search reapplies the index and exclusions.

Pass a `DiscoveryLookup` to `inventory` or `discover_with` to supply a `KnownSource` by source
name. Keep its key, dependency paths and fingerprint together. Devin and OpenCode can skip
attaching a snapshot when `reuse_snapshot` accepts a candidate. Request batch verification with
`wants_content_verify` and compare the cached hash in `verify_content`. `Source::content_hashes`
returns hashes keyed by source.

Three more methods of `DiscoveryLookup` carry Antigravity's links into another process, so that it
does not copy and open unchanged conversation databases again. They are used only with exclusions:

- `wants_links` returns `true` to have `save_links` called.
- `save_links` receives one `ConversationLinks` for each database for which `known_links` gave no
  value that fits, before a successful discovery returns. Serialize it in a self-describing format
  such as JSON and replace any value stored for its `database` path. Ancestors that yield no session
  get a call too. Each value holds only what that database says itself, without parents from the
  shared summaries.
- `known_links` returns the stored value for a path. Return `None` if it does not deserialize.
  Discovery uses it while the version, key, path and fingerprint match, and reads the database
  otherwise.

```rust
use slugline::sources::{ConversationLinks, DiscoveryLookup, KnownSource};
use std::{cell::RefCell, collections::BTreeMap, path::{Path, PathBuf}};

struct Cache {
    links: BTreeMap<PathBuf, ConversationLinks>,
    new: RefCell<Vec<ConversationLinks>>,
}

impl DiscoveryLookup for Cache {
    fn known(&self, _source: &str) -> Option<KnownSource> {
        None
    }
    fn known_links(&self, database: &Path) -> Option<ConversationLinks> {
        self.links.get(database).cloned()
    }
    fn wants_links(&self) -> bool {
        true
    }
    fn save_links(&self, links: ConversationLinks) {
        self.new.borrow_mut().push(links);
    }
}
```

Discovery calls `save_links` at most once per database, and can ask `known_links` for the same
database again. Load the stored links before the discovery and write the new ones together after it.

Links hold no exclusion verdict. Each discovery applies the current list to the whole chain, so a
newly listed ancestor hides descendants whose links are stored. Keep links in trusted storage: the
fingerprint covers the database, and cannot show that a stored parent was lost or altered.

`save_links` never receives links that involve a hidden conversation, whether it is listed itself or
descends from a listed one. Each new reader therefore reads descendants of a listed conversation
again, unless their links were stored before it was listed. Excluding only the path of an archived
copy does not hide the ID: list the ID as well. Links are also withheld when an ancestor could not
be read, and when the database was written less than two seconds before the read. A missing call
says nothing about a stored value.

Stored links name sessions. They stay correct when the list grows, but if your storage must not
keep excluded data, delete those that name an excluded session or belong to one of its descendants.
Delete links whose database is gone.

Reuse complete results with their diagnostics only when the reader version, policy, source and
fingerprint still match. Build an `ExclusionMatcher` with the roots and working directory using
`Exclusions::matcher`. Call `matching` on saved keys and dependencies before serving cached data. For a saved path with no
key, such as a diagnostic's source, use both `matching_path`, which checks the path itself, and
`Exclusions::mentioned_in`, which finds a listed ID in text such as a database source's
`#session=` suffix.
Rediscover if `Source::drifted` or `ParsedSession::recheck` signals a change. Stage callback output
until the parse succeeds.

## Append checkpoints

Use `AppendObserver` for uncompressed Claude, Codex, Droid and Pi JSONL. Persist `AppendState`
with the indexed entries in trusted storage. Its `options()` restores counters, the session seed
and a `ResumeGuard`. Pair it with `AppendObserver::resume` from the same state. A zero-byte
checkpoint starts a fresh parse.

`PrefixCheck::Whole` verifies every consumed byte. `Ends` checks the first 1 MiB chunk and
every chunk overlapping the last MiB. A middle edit can escape that check. `spot_checked` stays
true after any skipped bytes until a successful whole check. `checked_bytes` reports the number
of prefix bytes a check will read.

`finish` saves the session and counters through the last newline, before native title lookup.
The default parse can emit an unterminated final record. Keep entries with indices below
`state.entries` and replace any provisional suffix when resuming.

With a missing header the reader can use the filename as the ID. A header that first appears
after a nonempty checkpoint can change earlier origins. Resume then returns `Error::ResumeRejected`
before emission. An unterminated header after a nonempty prefix prevents a checkpoint. On
rejection, rediscover and rebuild the session from the start.

The reader checks the header before verifying the prefix. A late or missing header can require
scanning the whole file even with `Ends`. The byte count from `checked_bytes` covers hashing.

When `finish` returns `None`, use a whole read next time. This includes compressed transcripts,
Cursor, Devin, OpenCode and all Antigravity conversations. Antigravity export tails still work
with `TailCursor` for a single file.

With exclusions, `read_from_offset_in` clears a native Codex seed title. For Antigravity it
rebuilds metadata from the export, keeping seed timestamps and any derived title. Use a full
read to resolve current native metadata.
