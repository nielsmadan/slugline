//! Cursor agent transcripts with their `meta.json` and `store.db` companions.

use super::{
    Discovery, DiscoveryLookup, Fingerprint, Inventory, ParseObserver, ParseOptions, ParsedSession,
    PrivateSnapshot, RawSession, Source,
    jsonl::{ArchiveKind, archive_kind, assign_source_ids, content_entries, records},
    sqlite,
    value::{diagnostic, fingerprint, string},
};
use crate::{
    Agent, Diagnostic, DiscoveryContext, Entry, EntryOrigin, Error, Result, Session, SessionKey,
    TitleOrigin, exclude::Guard, origin,
};
use rusqlite::OptionalExtension;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Reads Cursor's JSONL agent transcripts; not resumable from a byte offset.
pub struct Cursor {
    staging: Option<PathBuf>,
    bound: DiscoveryContext,
}

struct CursorDependencies<'a> {
    transcript: &'a Path,
    own_metadata: &'a Path,
    parent_metadata: &'a Path,
    database: &'a Path,
}

impl<'a> CursorDependencies<'a> {
    fn from_paths(paths: &'a [PathBuf]) -> Result<Self> {
        let [transcript, own_metadata, parent_metadata, database, _, _, _] = paths else {
            return Err(Error::InvalidArgument(
                "Cursor source has invalid dependencies".into(),
            ));
        };
        Ok(Self {
            transcript,
            own_metadata,
            parent_metadata,
            database,
        })
    }

    fn paths(&self) -> Vec<PathBuf> {
        [self.transcript, self.own_metadata, self.parent_metadata]
            .into_iter()
            .map(Path::to_path_buf)
            .chain(sqlite::dependencies(self.database))
            .collect()
    }
}

impl Cursor {
    pub fn new(ctx: &DiscoveryContext) -> Self {
        Self {
            staging: None,
            bound: ctx.clone(),
        }
    }

    /// Takes database snapshots inside `staging`, a private `0700` directory.
    pub(crate) fn with_staging(ctx: &DiscoveryContext, staging: &Path) -> Self {
        Self {
            staging: Some(staging.into()),
            bound: ctx.clone(),
        }
    }

    fn validate(&self, raw: &RawSession, guard: &Guard<'_>) -> Result<()> {
        if guard.exclusions().is_empty() {
            return Ok(());
        }
        let path = Path::new(&raw.source);
        let archived = self.archived(path);
        let hidden = guard.hides(path) | (archived && guard.hides_archive(path));
        guard.check_raw(raw)?;
        if hidden {
            return Err(guard.excluded());
        }
        let invalid = || Error::InvalidArgument("invalid Cursor session".into());
        let roots = &self.bound.roots;
        let id = &raw.key.id;
        if raw.key.agent != Agent::Cursor
            || path.file_stem() != Some(id.as_ref())
            || path.extension().is_none_or(|e| e != "jsonl")
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(invalid());
        }
        let dependencies = CursorDependencies::from_paths(&raw.dependencies)?;
        let own = dependencies.own_metadata;
        let owner = dependencies.parent_metadata;
        let database = own.with_file_name("store.db");
        let (root, chats) = if archived {
            let archive = roots.archive.as_deref().ok_or_else(invalid)?;
            if own != path.with_extension("").join("meta.json") || own != owner {
                return Err(invalid());
            }
            (archive, archive)
        } else {
            let chat = |meta: &Path, id: &str| {
                meta.starts_with(&roots.cursor_chats)
                    && !meta
                        .components()
                        .any(|c| c == std::path::Component::ParentDir)
                    && meta.ends_with(Path::new(id).join("meta.json"))
            };
            let parent = parent(path);
            if owner == own
                && parent
                    .as_ref()
                    .is_some_and(|id| guard.hides(&roots.cursor_chats.join(id).join("meta.json")))
            {
                return Err(guard.excluded());
            }
            if !path
                .components()
                .any(|c| c.as_os_str() == "agent-transcripts")
                || !chat(own, id)
                || (own != owner && !parent.is_some_and(|id| chat(owner, &id)))
            {
                return Err(invalid());
            }
            (
                roots.cursor_projects.as_path(),
                roots.cursor_chats.as_path(),
            )
        };
        let expected = CursorDependencies {
            transcript: path,
            own_metadata: own,
            parent_metadata: owner,
            database: &database,
        }
        .paths();
        if guard.excludes(&raw.key, &expected) {
            return Err(guard.excluded());
        }
        if raw.dependencies != expected
            || raw
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| !sqlite::snapshot_matches(snapshot, &database))
        {
            return Err(invalid());
        }
        validate_companion(root, path)?;
        validate_companion(chats, own)?;
        validate_companion(chats, owner)
    }

    fn archived(&self, path: &Path) -> bool {
        self.bound
            .roots
            .archive
            .as_ref()
            .is_some_and(|a| path.starts_with(a))
    }
}

#[derive(Default)]
struct Walked {
    files: Vec<PathBuf>,
    folders: Vec<PathBuf>,
}

impl Walked {
    fn metadata(&self) -> BTreeMap<String, PathBuf> {
        let described = self
            .files
            .iter()
            .filter(|p| p.file_name().is_some_and(|n| n == "meta.json"))
            .filter_map(|p| p.parent());
        self.folders
            .iter()
            .map(PathBuf::as_path)
            .chain(described)
            .filter_map(|folder| {
                Some((
                    folder.file_name()?.to_str()?.to_owned(),
                    folder.join("meta.json"),
                ))
            })
            .collect()
    }
}

fn walk(root: &Path, guard: &Guard<'_>, found: &mut Walked) -> Result<()> {
    if guard.hides(root) {
        return Ok(());
    }
    let meta = match fs::symlink_metadata(root.components().as_path()) {
        Ok(meta) => meta,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(Error::Io {
                path: root.into(),
                source,
            });
        }
    };
    if !meta.is_dir() {
        return Err(Error::InvalidArgument(
            "Cursor root is not a regular directory".into(),
        ));
    }
    let mut directories = vec![root.to_owned()];
    while let Some(dir) = directories.pop() {
        for entry in fs::read_dir(&dir).map_err(|source| Error::Io {
            path: dir.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| Error::Io {
                path: dir.clone(),
                source,
            })?;
            if guard.hides(&entry.path()) {
                continue;
            }
            let ty = entry.file_type().map_err(|source| Error::Io {
                path: entry.path(),
                source,
            })?;
            if ty.is_dir() {
                found.folders.push(entry.path());
                directories.push(entry.path());
            } else if ty.is_file() {
                found.files.push(entry.path());
            }
        }
    }
    found.files.sort();
    found.folders.sort();
    Ok(())
}

fn validate_companion(root: &Path, path: &Path) -> Result<()> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| Error::InvalidArgument("Cursor companion is outside chat root".into()))?;
    let mut current = root.to_path_buf();
    for component in std::iter::once(None).chain(relative.components().map(Some)) {
        if let Some(component) = component {
            current.push(component);
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::InvalidArgument(
                    "Cursor companion traverses a symlink".into(),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(Error::Io {
                    path: current,
                    source,
                });
            }
        }
    }
    Ok(())
}

fn snapshot_for(
    database: &Path,
    snapshots: &mut BTreeMap<PathBuf, (Fingerprint, Arc<PrivateSnapshot>)>,
    staging: Option<&Path>,
    guard: &Guard<'_>,
) -> Result<Arc<PrivateSnapshot>> {
    let current = fingerprint(&sqlite::dependencies(database))?;
    if let Some((_, snapshot)) = snapshots
        .get(database)
        .filter(|(captured, _)| *captured == current)
    {
        return Ok(Arc::clone(snapshot));
    }
    let (snapshot, captured) = sqlite::guarded_snapshot(database, staging, guard)?;
    snapshots.insert(database.to_owned(), (captured, Arc::clone(&snapshot)));
    Ok(snapshot)
}

fn known(
    lookup: Option<&dyn DiscoveryLookup>,
    source: &str,
    id: Option<&str>,
    signature: &Fingerprint,
) -> bool {
    lookup
        .and_then(|lookup| lookup.known(source))
        .is_some_and(|known| {
            known.key.agent == Agent::Cursor
                && id.is_none_or(|id| known.key.id == id)
                && known.fingerprint == *signature
        })
}

fn archived_transcript(
    path: &Path,
    lookup: Option<&dyn DiscoveryLookup>,
    key: &SessionKey,
    dependencies: &[PathBuf],
) -> bool {
    let unchanged = lookup
        .and_then(|lookup| lookup.known(path.to_string_lossy().as_ref()))
        .is_some_and(|known| {
            known.key == *key
                && known.dependencies == dependencies
                && fingerprint(dependencies).is_ok_and(|f| f == known.fingerprint)
        });
    unchanged || matches!(archive_kind(path), Ok(ArchiveKind::Agent(Agent::Cursor)))
}

pub(crate) fn parent(path: &Path) -> Option<String> {
    (path.parent()?.file_name()? == "subagents")
        .then(|| {
            path.parent()?
                .parent()?
                .file_name()?
                .to_str()
                .map(str::to_owned)
        })
        .flatten()
}

fn metadata(path: &Path) -> Result<Value> {
    fingerprint(&[path.into()])?;
    let file = fs::File::open(path).map_err(|source| Error::Io {
        path: path.into(),
        source,
    })?;
    let value: Value = serde_json::from_reader(std::io::BufReader::new(file))?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(Error::InvalidArgument(
            "Cursor metadata is not an object".into(),
        ))
    }
}

fn db_metadata(snapshot: &PrivateSnapshot) -> Result<Value> {
    let connection = sqlite::open(snapshot)?;
    let transaction = connection.unchecked_transaction()?;
    let encoded: Option<String> = transaction
        .query_row("SELECT value FROM meta WHERE key='0'", [], |r| r.get(0))
        .optional()?;
    let Some(encoded) = encoded else {
        return Err(Error::InvalidArgument(
            "Cursor store metadata is missing".into(),
        ));
    };
    let bytes = encoded.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(Error::InvalidArgument(
            "Cursor store metadata is malformed".into(),
        ));
    }
    let decoded = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let a = char::from(pair[0]).to_digit(16);
            let b = char::from(pair[1]).to_digit(16);
            a.zip(b)
                .and_then(|(a, b)| u8::try_from(a * 16 + b).ok())
                .ok_or_else(|| Error::InvalidArgument("Cursor store metadata is malformed".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    let value: Value = serde_json::from_slice(&decoded)?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(Error::InvalidArgument(
            "Cursor store metadata is not an object".into(),
        ))
    }
}

fn prompt_time(text: &str) -> Option<jiff::Timestamp> {
    let (local, offset) = text.trim().strip_suffix(')')?.rsplit_once("(UTC")?;
    let mut local = local.trim();
    if let Some((weekday, rest)) = local.split_once(',')
        && !weekday.chars().any(|c| c.is_ascii_digit())
    {
        local = rest.trim();
    }
    let (date, time) = local.rsplit_once(',')?;
    let offset = if offset.is_empty() { "+0" } else { offset };
    let sign = offset.chars().next()?;
    if !matches!(sign, '+' | '-') {
        return None;
    }
    let (hours, minutes) = offset[1..]
        .split_once(':')
        .unwrap_or_else(|| (&offset[1..], "0"));
    let hours = hours.parse::<u8>().ok()?;
    let minutes = minutes.parse::<u8>().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    let input = format!(
        "{} {} {sign}{hours:02}{minutes:02}",
        date.trim(),
        time.replace(' ', "")
    );
    jiff::Timestamp::strptime("%b %d, %Y %I:%M%p %z", &input)
        .ok()
        .or_else(|| jiff::Timestamp::strptime("%B %d, %Y %I:%M%p %z", &input).ok())
}

fn clean_text(text: &str) -> (Option<jiff::Timestamp>, String) {
    let mut cleaned = text.to_owned();
    let mut timestamp = None;
    while let Some(start) = cleaned.find("<timestamp>") {
        let Some(end) = cleaned[start..].find("</timestamp>").map(|i| i + start) else {
            break;
        };
        if let Some(parsed) = prompt_time(&cleaned[start + 11..end]) {
            timestamp = timestamp.or(Some(parsed));
            let end = end + 12;
            let end = if cleaned[end..].starts_with('\n') {
                end + 1
            } else {
                end
            };
            cleaned.replace_range(start..end, "");
        } else {
            break;
        }
    }
    for tag in ["<user_query>", "</user_query>"] {
        cleaned = cleaned
            .replace(&format!("\n{tag}\n"), "\n")
            .replace(&format!("{tag}\n"), "\n")
            .replace(&format!("\n{tag}"), "\n")
            .replace(tag, "\n");
    }
    (timestamp, cleaned.trim().to_owned())
}

fn normalize(record: &Value) -> Vec<Entry> {
    let role = record["role"].as_str().unwrap_or("message");
    if !record["message"].is_object() {
        return Vec::new();
    }
    let mut content = record["message"]["content"].clone();
    let mut timestamp = None;
    if role == "user" {
        let blocks = match &mut content {
            Value::Array(blocks) => blocks.as_mut_slice(),
            other => std::slice::from_mut(other),
        };
        for block in blocks {
            let value = if block.is_string() {
                block
            } else if block["type"] == "text" {
                &mut block["text"]
            } else {
                continue;
            };
            if let Some(text) = value.as_str() {
                let (found, cleaned) = clean_text(text);
                timestamp = timestamp.or(found);
                *value = Value::String(cleaned);
            }
        }
    }
    let mut found = content_entries(Agent::Cursor, role, &content, record);
    if let Some(timestamp) = timestamp {
        for entry in &mut found {
            entry.timestamp = Some(timestamp.as_millisecond());
            entry.timestamp_raw = Some(timestamp.to_string());
        }
    }
    found
}

impl Source for Cursor {
    fn agent(&self) -> Agent {
        Agent::Cursor
    }

    fn discover_with(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
    ) -> Result<Discovery> {
        Ok(self
            .inventory(ctx, lookup, None)?
            .into_discovery(Agent::Cursor))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Keep the ordered discovery states together"
    )]
    fn inventory(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
        target: Option<&SessionKey>,
    ) -> Result<Inventory> {
        let guard = Guard::for_discovery(&self.bound, ctx)?;
        if target.is_some_and(|key| key.agent != Agent::Cursor || guard.lists(key)) {
            return Ok(Inventory {
                discovery: Discovery {
                    complete_agents: BTreeSet::from([Agent::Cursor]),
                    ..Discovery::default()
                },
                matches: guard.met(),
            });
        }
        let mut diagnostics = Vec::new();
        let mut projects = Walked::default();
        if walk(&ctx.roots.cursor_projects, &guard, &mut projects).is_err() {
            diagnostics.push(diagnostic(
                Agent::Cursor,
                &ctx.roots.cursor_projects,
                "source_unavailable",
                "Cursor transcripts could not be enumerated",
            ));
        }
        let mut chats = Walked::default();
        if walk(&ctx.roots.cursor_chats, &guard, &mut chats).is_err() {
            diagnostics.push(diagnostic(
                Agent::Cursor,
                &ctx.roots.cursor_chats,
                "metadata_unavailable",
                "Cursor chat metadata could not be enumerated",
            ));
        }
        let metadata = chats.metadata();
        let mut archived = Walked::default();
        if let Some(archive) = &self.bound.roots.archive
            && walk(archive, &guard, &mut archived).is_err()
        {
            diagnostics.push(diagnostic(
                Agent::Cursor,
                archive,
                "source_unavailable",
                "Archive could not be enumerated",
            ));
        }
        guard.refresh_paths();
        let mut snapshots = BTreeMap::<PathBuf, (Fingerprint, Arc<PrivateSnapshot>)>::new();
        let mut sessions = BTreeMap::<String, (bool, i128, RawSession)>::new();
        let live = projects
            .files
            .into_iter()
            .filter(|p| p.components().any(|c| c.as_os_str() == "agent-transcripts"));
        for path in live.chain(archived.files) {
            if target.is_some_and(|key| path.file_stem() != Some(key.id.as_ref())) {
                continue;
            }
            let archived = self.archived(&path);
            if !archived && path.extension().is_some_and(|e| e == "txt") {
                diagnostics.push(diagnostic(
                    Agent::Cursor,
                    &path,
                    "unsupported_transcript",
                    "Legacy Cursor text transcripts are unsupported",
                ));
                continue;
            }
            if path.extension().is_none_or(|e| e != "jsonl") {
                continue;
            }
            let id = path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            if Path::new(&id).file_name().is_none() {
                diagnostics.push(diagnostic(
                    Agent::Cursor,
                    &path,
                    "unsupported_transcript",
                    "Invalid Cursor transcript name",
                ));
                continue;
            }
            let key = SessionKey {
                agent: Agent::Cursor,
                id: id.clone(),
            };
            let (chat_root, own, owner) = match &self.bound.roots.archive {
                Some(archive) if archived => {
                    let own = path.with_extension("").join("meta.json");
                    (archive, own.clone(), own)
                }
                _ => {
                    let own = metadata
                        .get(&id)
                        .cloned()
                        .unwrap_or_else(|| ctx.roots.cursor_chats.join(&id).join("meta.json"));
                    let owner = match parent(&path) {
                        Some(parent) if metadata.contains_key(&parent) => metadata[&parent].clone(),
                        Some(parent)
                            if guard
                                .hides(&ctx.roots.cursor_chats.join(&parent).join("meta.json")) =>
                        {
                            continue;
                        }
                        _ => own.clone(),
                    };
                    (&ctx.roots.cursor_chats, own, owner)
                }
            };
            let database = own.with_file_name("store.db");
            let dependencies = CursorDependencies {
                transcript: &path,
                own_metadata: &own,
                parent_metadata: &owner,
                database: &database,
            }
            .paths();
            if guard.excludes(&key, &dependencies) | (archived && guard.hides_archive(&path)) {
                continue;
            }
            if archived && !archived_transcript(&path, lookup, &key, &dependencies) {
                continue;
            }
            let source = path.to_string_lossy().into_owned();
            let result: Result<(i128, RawSession)> = (|| {
                for companion in [&own, &owner] {
                    validate_companion(chat_root, companion)?;
                }
                let signature = fingerprint(&dependencies)?;
                let cached = known(lookup, &source, Some(&id), &signature);
                let snapshot = if database.exists() && !cached {
                    Some(snapshot_for(
                        &database,
                        &mut snapshots,
                        self.staging.as_deref(),
                        &guard,
                    )?)
                } else {
                    None
                };
                if fingerprint(&dependencies)? != signature {
                    return Err(Error::InvalidArgument(
                        "Cursor dependencies changed during discovery".into(),
                    ));
                }
                let meta = fs::metadata(&path).map_err(|source| Error::Io {
                    path: path.clone(),
                    source,
                })?;
                Ok((
                    i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
                    RawSession {
                        key,
                        source,
                        dependencies,
                        fingerprint: signature,
                        snapshot,
                    },
                ))
            })();
            match result {
                Ok((time, raw)) => {
                    if !owner.exists() && (owner == own || !own.exists()) {
                        diagnostics.push(diagnostic(
                            Agent::Cursor,
                            &path,
                            "metadata_unavailable",
                            "Cursor companion metadata is missing",
                        ));
                    }
                    let rank = (!archived, time);
                    if sessions.get(&id).is_none_or(|(old_live, old_time, old)| {
                        rank > (*old_live, *old_time)
                            || rank == (*old_live, *old_time) && raw.source < old.source
                    }) {
                        sessions.insert(id, (!archived, time, raw));
                    }
                }
                Err(Error::Excluded(_)) => {}
                Err(_) => diagnostics.push(diagnostic(
                    Agent::Cursor,
                    &path,
                    "source_unavailable",
                    "Cursor dependencies could not be read consistently",
                )),
            }
        }
        let complete_agents = if diagnostics.is_empty() {
            BTreeSet::from([Agent::Cursor])
        } else {
            BTreeSet::new()
        };
        Ok(Inventory {
            matches: guard.met(),
            discovery: Discovery {
                sessions: sessions.into_values().map(|(_, _, raw)| raw).collect(),
                diagnostics,
                complete_agents,
                ..Discovery::default()
            },
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Keep the ordered parsing states together"
    )]
    fn parse(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        _observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        sqlite::require_full_read(Agent::Cursor, options)?;
        let guard = Guard::new(&self.bound)?;
        self.validate(raw, &guard)?;
        let dependencies = CursorDependencies::from_paths(&raw.dependencies)?;
        let path = dependencies.transcript;
        let mut diagnostics: Vec<Diagnostic> = Vec::new();
        let own = match metadata(dependencies.own_metadata) {
            Ok(meta) => meta,
            Err(_)
                if dependencies.own_metadata != dependencies.parent_metadata
                    && !dependencies.own_metadata.exists() =>
            {
                Value::Null
            }
            Err(_) => {
                diagnostics.push(diagnostic(
                    Agent::Cursor,
                    path,
                    "metadata_unavailable",
                    "Cursor companion metadata is missing or malformed",
                ));
                Value::Null
            }
        };
        let owner = if dependencies.own_metadata == dependencies.parent_metadata {
            own.clone()
        } else {
            match metadata(dependencies.parent_metadata) {
                Ok(meta) => meta,
                Err(Error::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound && own.is_object() =>
                {
                    own.clone()
                }
                Err(_) => {
                    diagnostics.push(diagnostic(
                        Agent::Cursor,
                        path,
                        "metadata_unavailable",
                        "Cursor parent metadata is missing or malformed",
                    ));
                    Value::Null
                }
            }
        };
        let db = if dependencies.database.exists() {
            let result = raw.snapshot.as_ref().map_or_else(
                || {
                    sqlite::guarded_snapshot(dependencies.database, self.staging.as_deref(), &guard)
                        .and_then(|(snapshot, _)| db_metadata(&snapshot))
                },
                |snapshot| db_metadata(snapshot),
            );
            match result {
                Err(error @ Error::Excluded(_)) => return Err(error),
                result => result.ok(),
            }
        } else {
            Some(Value::Null)
        };
        let unread_database = db.is_none();
        if unread_database {
            diagnostics.push(diagnostic(
                Agent::Cursor,
                path,
                "metadata_unavailable",
                "Cursor database metadata could not be read",
            ));
        }
        let db = db.unwrap_or(Value::Null);
        let metadata = fs::metadata(path).map_err(|source| Error::Io {
            path: path.into(),
            source,
        })?;
        let parent = parent(path).map(|id| SessionKey {
            agent: Agent::Cursor,
            id,
        });
        let session_origin =
            (parent.is_some() || !db["subagentInfo"].is_null()).then_some(EntryOrigin::Subagent);
        let title = string(&own, "title").or_else(|| string(&db, "name"));
        let mut session = Session {
            key: raw.key.clone(),
            title_origin: title.as_ref().map(|_| TitleOrigin::Native),
            title,
            cwd: string(&owner, "cwd").map(PathBuf::from),
            branch: None,
            started_at: own["createdAtMs"].as_i64(),
            updated_at: own["createdAtMs"].as_i64(),
            source_updated_at: Some(metadata.mtime() * 1000 + metadata.mtime_nsec() / 1_000_000),
            parent,
            source: raw.source.clone(),
            archived: self.archived(path),
        };
        let mut pending = None;
        let mut index = 0;
        let tally = records(path, self.bound.now_ms, &mut |line, record| {
            let mut entries = normalize(record);
            assign_source_ids(&format!("line:{line}"), &mut entries);
            for mut entry in entries {
                entry.session = session.key.clone();
                entry.index = index;
                if let Some(ts) = entry.timestamp {
                    session.started_at = Some(session.started_at.map_or(ts, |old| old.min(ts)));
                    session.updated_at = Some(session.updated_at.map_or(ts, |old| old.max(ts)));
                }
                super::derive_title(&mut session, &entry);
                origin::apply_session_automated(&mut entry, session_origin);
                if let Some(previous) = pending.replace(entry) {
                    emit(previous)?;
                }
                index += 1;
            }
            Ok(true)
        })?;
        if let Some(mut entry) = pending {
            if entry.timestamp.is_none() {
                entry.timestamp = own["updatedAtMs"].as_i64();
            }
            if let Some(ts) = entry.timestamp {
                session.started_at = Some(session.started_at.map_or(ts, |old| old.min(ts)));
                session.updated_at = Some(session.updated_at.map_or(ts, |old| old.max(ts)));
            }
            emit(entry)?;
        }
        if tally.malformed > 0 {
            diagnostics.push(diagnostic(
                Agent::Cursor,
                path,
                "malformed_records",
                "Cursor transcript contains malformed records",
            ));
        }
        Ok(ParsedSession {
            session,
            complete: diagnostics.is_empty(),
            diagnostics,
            recheck: tally.recheck || unread_database,
            consumed: None,
            lines: None,
            entries: index,
            malformed: tally.malformed,
            torn: false,
            boundary_session: None,
            boundary_entries: None,
            file_identity: None,
            companions: None,
            content_hash: None,
        })
    }

    fn transcript<'a>(&self, raw: &'a RawSession) -> Option<&'a Path> {
        CursorDependencies::from_paths(&raw.dependencies)
            .ok()
            .map(|dependencies| dependencies.transcript)
    }

    fn drifted(&self, raw: &RawSession) -> bool {
        Guard::new(&self.bound)
            .and_then(|guard| self.validate(raw, &guard))
            .and_then(|()| fingerprint(&raw.dependencies))
            .map_or(true, |current| current != raw.fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reused_snapshot_tracks_database_revision() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("store.db");
        let writer = rusqlite::Connection::open(&database).unwrap();
        writer.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT); INSERT INTO meta VALUES('0', '7b226e616d65223a226669727374227d');").unwrap();
        let mut snapshots = BTreeMap::new();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(directory.path(), &BTreeMap::new()).unwrap(),
            0,
        );
        let guard = Guard::new(&ctx).unwrap();
        let first = snapshot_for(&database, &mut snapshots, None, &guard).unwrap();
        assert_eq!(db_metadata(&first).unwrap()["name"], "first");
        writer
            .execute(
                "UPDATE meta SET value='7b226e616d65223a226c61746572227d'",
                [],
            )
            .unwrap();
        let later = snapshot_for(&database, &mut snapshots, None, &guard).unwrap();
        assert_eq!(db_metadata(&later).unwrap()["name"], "later");
        assert_eq!(
            snapshots[&database].0,
            fingerprint(&sqlite::dependencies(&database)).unwrap()
        );
        assert!(!Arc::ptr_eq(&first, &later));
    }
}
