//! The shared reader for agents that store one JSONL transcript per session.

pub(crate) mod scan;
mod titles;

use super::{
    Discovery, DiscoveryLookup, FileIdentity, KnownSource, ParseObserver, ParseOptions,
    ParsedSession, RawSession,
    value::{diagnostic, fingerprint, flatten, io, string, timestamp, tool_text},
};
use crate::{
    Agent, Diagnostic, DiscoveryContext, Entry, EntryOrigin, Error, Inventory, Kind, Result,
    Searchable, Session, SessionKey, Timestamp, TitleOrigin, exclude::Guard, origin,
};
use scan::{Scan, decoded, leading, modified_ms, open_regular, recent, scan, scan_file};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufReader, Seek, SeekFrom},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
};
use titles::Names;

pub use scan::{Tally, records};
#[cfg(any(test, feature = "test-hooks"))]
pub use titles::{FAILING_TITLE_READS, fail_title_reads};
pub use titles::{UNAVAILABLE_TITLE_MARK, drifted, hashed};

/// Reads the JSONL transcripts of Claude Code, Codex, Droid or Pi.
pub struct FileReader {
    bound: Option<DiscoveryContext>,
    agent: Agent,
    archives: Vec<PathBuf>,
    shared: Option<PathBuf>,
    names: Option<Names>,
    now_ms: Timestamp,
}

struct Dependencies<'a> {
    transcript: &'a PathBuf,
    companions: &'a [PathBuf],
}

impl<'a> Dependencies<'a> {
    fn of(raw: &'a RawSession) -> Option<Self> {
        let (transcript, companions) = raw.dependencies.split_first()?;
        Some(Self {
            transcript,
            companions,
        })
    }
}

/// The transcript file of a JSONL session.
pub fn transcript(raw: &RawSession) -> Option<&Path> {
    Dependencies::of(raw).map(|dependencies| dependencies.transcript.as_path())
}

pub(crate) fn compressed(path: &Path) -> bool {
    path.extension().is_some_and(|x| x == "zst")
        && path
            .file_stem()
            .is_some_and(|s| Path::new(s).extension().is_some_and(|x| x == "jsonl"))
}

fn readable(path: PathBuf) -> PathBuf {
    let plain = path.with_extension("");
    if compressed(&path) && fs::symlink_metadata(&plain).is_ok_and(|m| m.is_file()) {
        plain
    } else {
        path
    }
}

fn walk(root: &Path, files: &mut Vec<PathBuf>, zst: bool, guard: &Guard<'_>) -> Result<()> {
    if guard.hides(root) {
        return Ok(());
    }
    let metadata = match fs::symlink_metadata(root.components().as_path()) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io(root, e)),
    };
    if metadata.file_type().is_symlink() {
        return Err(Error::InvalidArgument("source root is a symlink".into()));
    }
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory).map_err(|e| io(&directory, e))? {
            let entry = entry.map_err(|e| io(&directory, e))?;
            let path = entry.path();
            let ty = entry.file_type().map_err(|e| io(&path, e))?;
            if ty.is_dir() && !guard.hides_known(&path, ty) {
                directories.push(path);
            } else if ty.is_file()
                && (path.extension().is_some_and(|x| x == "jsonl") || (zst && compressed(&path)))
                && !guard.hides_known(&path, ty)
            {
                files.push(path);
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Header {
    line: Option<u64>,
    id: Option<String>,
    parent: Option<String>,
    cwd: Option<PathBuf>,
    branch: Option<String>,
    origin: Option<EntryOrigin>,
}

fn in_subagents_dir(path: &Path) -> bool {
    path.parent()
        .is_some_and(|p| p.file_name().is_some_and(|n| n == "subagents"))
}

fn header_record(agent: Agent, path: &Path, header: &mut Header, record: &Value) -> bool {
    let kind = record["type"].as_str().unwrap_or("");
    let payload = &record["payload"];
    let flag = |value: &Value, name: &str| value[name].as_bool().unwrap_or(false);
    match agent {
        Agent::Claude => {
            if let Some(id) = string(record, "sessionId") {
                if in_subagents_dir(path)
                    || (string(record, "agentId").is_some()
                        && path.iter().any(|name| name == "subagents"))
                {
                    header.id = string(record, "agentId")
                        .or_else(|| path.file_stem().map(|s| s.to_string_lossy().into_owned()));
                    header.parent = Some(id);
                    header.origin = Some(EntryOrigin::Subagent);
                } else {
                    header.id = Some(id);
                }
                header.cwd = string(record, "cwd").map(PathBuf::from);
                if flag(record, "isSidechain") {
                    header.origin = Some(EntryOrigin::Subagent);
                }
                return false;
            }
        }
        Agent::Codex if kind == "session_meta" => {
            header.id = string(payload, "id").or_else(|| string(payload, "session_id"));
            header.parent = string(payload, "parent_thread_id")
                .or_else(|| string(payload, "forked_from_id"))
                .or_else(|| {
                    string(
                        &payload["source"]["subagent"]["thread_spawn"],
                        "parent_thread_id",
                    )
                })
                .or_else(|| {
                    string(payload, "session_id").filter(|s| Some(s) != header.id.as_ref())
                });
            header.cwd = string(payload, "cwd").map(PathBuf::from);
            header.branch = string(&payload["git"], "branch");
            let source = &payload["source"];
            header.origin = if source.get("subagent").is_some() {
                Some(EntryOrigin::Subagent)
            } else {
                (!source.is_null() && source != "cli" && source != "vscode")
                    .then_some(EntryOrigin::System)
            };
            return false;
        }
        Agent::Droid if kind == "session_start" => {
            header.id = string(record, "id");
            header.parent = string(record, "callingSessionId");
            header.cwd = string(record, "cwd").map(PathBuf::from);
            header.origin = header.parent.as_ref().map(|_| EntryOrigin::Subagent);
            return false;
        }
        Agent::Pi if kind == "session" => {
            header.id = string(record, "id");
            header.parent = string(record, "parentSessionId").or_else(|| {
                string(record, "parentSession").map(|s| fallback_id(agent, Path::new(&s)))
            });
            header.cwd = string(record, "cwd").map(PathBuf::from);
            header.origin = if flag(record, "isSubagent")
                || path
                    .components()
                    .any(|part| part.as_os_str() == "subagents")
            {
                Some(EntryOrigin::Subagent)
            } else {
                flag(record, "automated").then_some(EntryOrigin::System)
            };
            return false;
        }
        _ => {}
    }
    true
}

fn header(agent: Agent, path: &Path, file: &File) -> Result<Header> {
    let mut header = Header::default();
    scan_file(path, file, false, &mut |line, record| {
        let more = header_record(agent, path, &mut header, record);
        if !more {
            header.line = Some(line);
        }
        Ok(more)
    })?;
    if agent == Agent::Claude && in_subagents_dir(path) {
        header.origin = Some(EntryOrigin::Subagent);
        header.parent = header.parent.or_else(|| {
            path.parent()?
                .parent()?
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
        });
    }
    Ok(header)
}

fn fallback_id(agent: Agent, path: &Path) -> String {
    let plain = path.with_extension("");
    let path = if compressed(path) { &plain } else { path };
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    if agent == Agent::Pi {
        stem.split_once('_')
            .map_or_else(|| stem.to_string(), |(_, id)| id.to_string())
    } else {
        stem.into_owned()
    }
}

pub(crate) enum ArchiveKind {
    Agent(Agent),
    Unknown,
}

pub(crate) fn archive_kind(path: &Path) -> Result<ArchiveKind> {
    let mut found = ArchiveKind::Unknown;
    leading(path, &mut |record| {
        let kind = record["type"].as_str().unwrap_or("");
        let agent = match kind {
            "session_meta" if record["payload"].is_object() => Some(Agent::Codex),
            "session_start" => Some(Agent::Droid),
            "session" => Some(Agent::Pi),
            _ => None,
        };
        if let Some(agent) = agent {
            found = ArchiveKind::Agent(agent);
            return false;
        }
        if record["step_index"].is_u64()
            && matches!(
                record["source"].as_str(),
                Some("USER_EXPLICIT" | "MODEL" | "SYSTEM" | "SYSTEM_SDK")
            )
            && record["type"].is_string()
        {
            found = ArchiveKind::Agent(Agent::Antigravity);
            return false;
        }
        if record.get("type").is_none()
            && record["role"].is_string()
            && record["message"].is_object()
        {
            found = ArchiveKind::Agent(Agent::Cursor);
            return false;
        }
        if matches!(kind, "session_meta" | "session_start" | "session")
            || (kind == "message" && record["message"]["role"].is_string())
            || record["role"].is_string()
        {
            return false;
        }
        if matches!(kind, "custom-title" | "ai-title")
            || (matches!(kind, "user" | "assistant")
                && (record["message"].is_object() || record["message"].is_string()))
        {
            found = ArchiveKind::Agent(Agent::Claude);
            return false;
        }
        true
    })?;
    Ok(found)
}

struct Candidate {
    live: bool,
    modified: i128,
    raw: RawSession,
}

impl Candidate {
    fn beats(&self, other: &Self) -> bool {
        match (self.live, self.modified).cmp(&(other.live, other.modified)) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => self.raw.source < other.raw.source,
            std::cmp::Ordering::Less => false,
        }
    }
}

fn record_id(record: &Value, line: u64) -> String {
    string(record, "uuid")
        .or_else(|| string(record, "id"))
        .or_else(|| string(&record["payload"], "id"))
        .unwrap_or_else(|| format!("record:{line}"))
}

pub(crate) const CONTINUATION: &str = "+";

/// Numbers one record's entries `{base}:{ordinal}`; a later segment split from the same block
/// becomes `{base}:{ordinal}.{segment}`.
pub(crate) fn assign_source_ids(base: &str, entries: &mut [Entry]) {
    let mut ordinal = 0_usize;
    let mut segment = 0_usize;
    for entry in entries {
        if entry.source_id == CONTINUATION && ordinal > 0 {
            segment += 1;
            entry.source_id = format!("{base}:{}.{segment}", ordinal - 1);
        } else {
            entry.source_id = format!("{base}:{ordinal}");
            ordinal += 1;
            segment = 0;
        }
    }
}

pub(crate) fn rejected(options: &ParseOptions, otherwise: Error) -> Error {
    if options.guard.is_some() {
        Error::ResumeRejected
    } else {
        otherwise
    }
}

pub(crate) fn validate(options: &ParseOptions, path: &Path) -> Result<()> {
    if options.start_offset == 0
        && (options.start_line > 0
            || options.start_index > 0
            || options.start_malformed > 0
            || options.seed_session.is_some())
    {
        return Err(Error::InvalidArgument(
            "resume counters and seed session require a nonzero start offset".into(),
        ));
    }
    if options.start_line > options.start_offset
        || options.start_index > options.start_offset
        || options.start_malformed > options.start_line
    {
        return Err(rejected(
            options,
            Error::InvalidArgument("resume counters exceed the prefix".into()),
        ));
    }
    if options.start_offset > 0 && compressed(path) {
        return Err(Error::InvalidArgument(
            "compressed transcripts cannot be read from a byte offset".into(),
        ));
    }
    Ok(())
}

pub(crate) fn newline_before(file: &File, path: &Path, offset: u64) -> Result<bool> {
    let mut byte = [0_u8];
    file.read_exact_at(&mut byte, offset - 1)
        .map_err(|e| io(path, e))?;
    Ok(byte[0] == b'\n')
}

impl FileReader {
    pub fn new(agent: Agent, ctx: &DiscoveryContext) -> Self {
        let shared = ctx.roots.archive.clone();
        let mut archives = match agent {
            Agent::Codex => vec![ctx.roots.codex_archived_sessions.clone()],
            _ => Vec::new(),
        };
        archives.extend(shared.iter().cloned());
        Self {
            bound: Some(ctx.clone()),
            agent,
            archives,
            shared,
            names: (agent == Agent::Codex)
                .then(|| Names::new(ctx.roots.codex_session_index.clone(), ctx.now_ms)),
            now_ms: ctx.now_ms,
        }
    }

    const fn standalone(agent: Agent, now_ms: Timestamp) -> Self {
        Self {
            bound: None,
            agent,
            archives: Vec::new(),
            shared: None,
            names: None,
            now_ms,
        }
    }

    fn unavailable(&self, path: &Path, message: &str) -> Diagnostic {
        diagnostic(self.agent, path, "source_unavailable", message)
    }

    fn archived(&self, path: &Path) -> bool {
        self.archives
            .iter()
            .any(|archive| path.starts_with(archive))
    }

    fn enumerate(&self, root: &Path, guard: &Guard<'_>) -> (Vec<PathBuf>, Vec<Diagnostic>) {
        let zst = self.agent == Agent::Codex;
        let mut files = Vec::new();
        let mut diagnostics = Vec::new();
        if walk(root, &mut files, zst, guard).is_err() {
            diagnostics
                .push(self.unavailable(root, "Required session store could not be enumerated"));
        }
        for archive in &self.archives {
            if walk(archive, &mut files, zst, guard).is_err() {
                diagnostics.push(self.unavailable(archive, "Archive could not be enumerated"));
            }
        }
        let mut files: Vec<_> = files.into_iter().map(readable).collect();
        files.sort();
        files.dedup();
        (files, diagnostics)
    }

    fn admitted(&self, path: &Path) -> std::result::Result<bool, Diagnostic> {
        if !self.shared.as_ref().is_some_and(|a| path.starts_with(a)) {
            return Ok(true);
        }
        let zst = compressed(path);
        let owner = self.agent == if zst { Agent::Codex } else { Agent::Claude };
        match archive_kind(path) {
            Ok(ArchiveKind::Agent(agent)) if agent == self.agent => Ok(true),
            Ok(kind) if owner && (zst || matches!(kind, ArchiveKind::Unknown)) => Err(diagnostic(
                self.agent,
                path,
                "archive_format_unknown",
                "Archive transcript format could not be identified",
            )),
            Err(_) if owner => Err(self.unavailable(path, "Archive transcript could not be read")),
            _ => Ok(false),
        }
    }

    fn dependencies(&self, path: &Path) -> Vec<PathBuf> {
        let mut dependencies = vec![path.to_path_buf()];
        if self.agent == Agent::Droid {
            dependencies.push(path.with_extension("settings.json"));
        }
        dependencies
    }

    fn candidate(
        &self,
        path: &Path,
        guard: &Guard<'_>,
        marks: Option<&titles::Marks>,
        lookup: Option<&dyn DiscoveryLookup>,
    ) -> std::result::Result<Option<Candidate>, Diagnostic> {
        let unreadable = || self.unavailable(path, "Session metadata could not be read");
        if guard.hides_if_archived(path) {
            return Ok(None);
        }
        if path.to_str().is_none() && !guard.exclusions().is_empty() {
            return Err(unreadable());
        }
        let source = path.to_string_lossy().into_owned();
        let mut dependencies = self.dependencies(path);
        let known: Option<KnownSource> = lookup
            .and_then(|lookup| lookup.known(&source))
            .filter(|known| known.key.agent == self.agent);
        if guard.hides_any(&dependencies) {
            return Ok(None);
        }
        let base = fingerprint(&dependencies).map_err(|_| unreadable())?;
        if marks.is_some()
            && let Some(names) = &self.names
        {
            dependencies.push(names.path().to_path_buf());
        }
        let signed =
            |id: &str| marks.map_or_else(|| base.clone(), |m| m.sign(&base, id, known.as_ref()));
        let cached = known.as_ref().filter(|known| {
            known.dependencies == dependencies && known.fingerprint == signed(&known.key.id)
        });
        if cached.is_some_and(|known| guard.lists(&known.key)) {
            return Ok(None);
        }
        let named = |id: &str| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().contains(id))
        };
        let cached =
            cached.filter(|known| !guard.exclusions().has_session_ids() || named(&known.key.id));
        if cached.is_none() && !self.admitted(path)? {
            return Ok(None);
        }
        let identify = || -> Result<(SessionKey, i128)> {
            let key = match cached {
                Some(cached) => cached.key.clone(),
                None => SessionKey {
                    agent: self.agent,
                    id: header(self.agent, path, &open_regular(path)?)?
                        .id
                        .unwrap_or_else(|| fallback_id(self.agent, path)),
                },
            };
            let m = fs::metadata(path).map_err(|e| io(path, e))?;
            Ok((
                key,
                i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()),
            ))
        };
        let (key, modified) = identify().map_err(|_| unreadable())?;
        if guard.lists(&key) {
            return Ok(None);
        }
        Ok(Some(Candidate {
            live: !self.archived(path),
            modified,
            raw: RawSession {
                fingerprint: signed(&key.id),
                key,
                source,
                dependencies,
                snapshot: None,
            },
        }))
    }

    pub fn discover_with(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
    ) -> Result<Discovery> {
        Ok(self
            .inventory(ctx, lookup, None)?
            .into_discovery(self.agent))
    }

    pub(super) fn inventory(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
        key: Option<&SessionKey>,
    ) -> Result<Inventory> {
        let guard = Guard::for_discovery(self.bound.as_ref().unwrap_or(ctx), ctx)?;
        if key.is_some_and(|key| key.agent != self.agent || guard.lists(key)) {
            return Ok(Inventory {
                discovery: Discovery {
                    complete_agents: BTreeSet::from([self.agent]),
                    ..Discovery::default()
                },
                matches: guard.met(),
            });
        }
        let root = match self.agent {
            Agent::Claude => &ctx.roots.claude_projects,
            Agent::Codex => &ctx.roots.codex_sessions,
            Agent::Droid => &ctx.roots.droid_sessions,
            Agent::Pi => &ctx.roots.pi_sessions,
            _ => return Err(Error::InvalidArgument("not a JSONL agent".into())),
        };
        let (files, mut diagnostics) = self.enumerate(root, &guard);
        guard.refresh_paths();
        let marks = self
            .names
            .as_ref()
            .filter(|n| !guard.hides(n.path()))
            .map(|n| n.marks(&guard));
        let groups: [Vec<_>; 2] = if let Some(key) = key {
            files
                .into_iter()
                .partition::<Vec<_>, _>(|path| {
                    path.file_name()
                        .is_some_and(|name| name.to_string_lossy().contains(&key.id))
                        || lookup
                            .and_then(|lookup| lookup.known(&path.to_string_lossy()))
                            .is_some_and(|known| known.key == *key)
                })
                .into()
        } else {
            [files, Vec::new()]
        };
        let mut chosen: BTreeMap<String, Candidate> = BTreeMap::new();
        for group in groups {
            for path in group {
                match self.candidate(&path, &guard, marks.as_ref(), lookup) {
                    Ok(Some(candidate)) if key.is_none_or(|key| key == &candidate.raw.key) => {
                        if chosen
                            .get(&candidate.raw.key.id)
                            .is_none_or(|old| candidate.beats(old))
                        {
                            chosen.insert(candidate.raw.key.id.clone(), candidate);
                        }
                    }
                    Ok(_) => {}
                    Err(diagnostic) => diagnostics.push(diagnostic),
                }
            }
            if key.is_none_or(|key| chosen.contains_key(&key.id)) {
                break;
            }
        }
        let complete_agents = if diagnostics.is_empty() {
            BTreeSet::from([self.agent])
        } else {
            BTreeSet::new()
        };
        Ok(Inventory {
            matches: guard.met(),
            discovery: Discovery {
                sessions: chosen
                    .into_values()
                    .map(|candidate| candidate.raw)
                    .collect(),
                diagnostics,
                advisories: marks.map(|marks| marks.advisories).unwrap_or_default(),
                complete_agents,
            },
        })
    }

    fn check_input(
        &self,
        guard: &Guard<'_>,
        raw: &RawSession,
        options: &ParseOptions,
    ) -> Result<()> {
        if guard.exclusions().is_empty() {
            return Ok(());
        }
        let path = Path::new(&raw.source);
        if raw.key.agent != self.agent {
            return Err(Error::InvalidArgument(
                "source and session agents differ".into(),
            ));
        }
        let hidden = guard.hides_any(&self.dependencies(path))
            | guard.hides_if_archived(path)
            | guard.lists_id(self.agent, &fallback_id(self.agent, path))
            | options
                .guard
                .as_ref()
                .is_some_and(|resume| guard.lists(&resume.key))
            | options
                .seed_session
                .as_ref()
                .is_some_and(|seed| guard.lists(&seed.key) | guard.hides(Path::new(&seed.source)));
        guard.check_raw(raw)?;
        if hidden {
            return Err(Error::Excluded(guard.met().entries));
        }
        Ok(())
    }

    pub(super) fn drifted(&self, raw: &RawSession) -> bool {
        if let Some(ctx) = &self.bound
            && !ctx.exclusions().is_empty()
            && Guard::new(ctx)
                .and_then(|guard| self.check_input(&guard, raw, &ParseOptions::default()))
                .is_err()
        {
            return true;
        }
        drifted(raw)
    }

    fn companions(&self, raw: &RawSession) -> Result<String> {
        let rest: Vec<PathBuf> = Dependencies::of(raw)
            .map_or(&[][..], |dependencies| dependencies.companions)
            .iter()
            .filter(|path| {
                self.names
                    .as_ref()
                    .is_none_or(|names| names.path() != *path)
            })
            .cloned()
            .collect();
        Ok(if rest.is_empty() {
            String::new()
        } else {
            fingerprint(&rest)?.signature
        })
    }

    fn settings(
        &self,
        path: &Path,
        guard: Option<&Guard<'_>>,
    ) -> Result<(bool, Option<Diagnostic>)> {
        if self.agent != Agent::Droid {
            return Ok((false, None));
        }
        let settings = path.with_extension("settings.json");
        if let Some(guard) = guard {
            guard.refresh_paths();
            if guard.hides(&settings) {
                return Err(Error::Excluded(guard.met().entries));
            }
        }
        fingerprint(std::slice::from_ref(&settings))?;
        Ok(match open_regular(&settings) {
            Ok(file) => match serde_json::from_reader::<_, Value>(BufReader::new(file)) {
                Ok(value) if value.is_object() => (
                    value["tags"]
                        .as_array()
                        .is_some_and(|tags| tags.iter().any(|tag| tag["name"] == "exec")),
                    None,
                ),
                _ => (
                    false,
                    Some(diagnostic(
                        self.agent,
                        &settings,
                        "malformed_metadata",
                        "Settings are not a JSON object",
                    )),
                ),
            },
            Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                (false, None)
            }
            Err(_) => (
                false,
                Some(self.unavailable(&settings, "Settings could not be read")),
            ),
        })
    }

    fn session(&self, raw: &RawSession, path: &Path, key: SessionKey, header: Header) -> Session {
        Session {
            key,
            title: None,
            title_origin: None,
            source_updated_at: None,
            cwd: header.cwd,
            branch: header.branch,
            started_at: None,
            updated_at: None,
            parent: header.parent.map(|id| SessionKey {
                agent: self.agent,
                id,
            }),
            source: raw.source.clone(),
            archived: self.archived(path),
        }
    }

    /// A late header can change earlier entry origins, so check for it before emitting entries.
    #[expect(
        clippy::too_many_lines,
        reason = "Keep header lookup, prefix verification and parsing on one file handle"
    )]
    pub fn parse(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        mut observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        let path = Path::new(&raw.source);
        let guard = self.bound.as_ref().map(Guard::new).transpose()?;
        if let Some(guard) = &guard {
            self.check_input(guard, raw, options)?;
        }
        validate(options, path)?;
        let zst = compressed(path);
        let offset = options.start_offset;
        let mut file = open_regular(path)?;
        let h = header(self.agent, path, &file)?;
        let header_line = h.line;
        let key = SessionKey {
            agent: self.agent,
            id: h
                .id
                .clone()
                .unwrap_or_else(|| fallback_id(self.agent, path)),
        };
        if let Some(guard) = &guard
            && guard.lists(&key)
        {
            return Err(Error::Excluded(guard.met().entries));
        }
        if guard
            .as_ref()
            .is_some_and(|guard| !guard.exclusions().is_empty())
            && !raw.key.id.is_empty()
            && raw.key != key
        {
            return Err(rejected(
                options,
                Error::InvalidArgument("session changed after discovery".into()),
            ));
        }
        let metadata = file.metadata().map_err(|e| io(path, e))?;
        let identity = FileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        let companions = self.companions(raw)?;
        if options.guard.as_ref().is_some_and(|guard| {
            guard.key != key
                || guard.identity != identity
                || guard.companions != companions
                || (offset > 0 && header_line.is_some_and(|line| line > options.start_line))
        }) {
            return Err(Error::ResumeRejected);
        }
        if metadata.len() < offset {
            return Err(rejected(
                options,
                Error::OffsetOutOfBounds {
                    path: path.into(),
                    offset,
                    len: metadata.len(),
                },
            ));
        }
        if options
            .seed_session
            .as_ref()
            .is_some_and(|seed| seed.key != key)
        {
            return Err(Error::ResumeRejected);
        }
        if !zst && let Some(observer) = observer.as_deref_mut() {
            observer
                .verify_options(raw, options)
                .and_then(|()| observer.verify_prefix(&mut file, offset))
                .map_err(|error| match error {
                    Error::ResumeRejected | Error::Callback(_) => error,
                    _ if offset > 0 || options.guard.is_some() => Error::ResumeRejected,
                    _ => error,
                })?;
        }
        if offset > 0 && !newline_before(&file, path, offset)? {
            return Err(rejected(
                options,
                Error::InvalidArgument("byte offset must align to a newline boundary".into()),
            ));
        }
        let session_origin = h.origin;
        let derive = offset == 0 || options.seed_session.is_some();
        let mut session = options
            .seed_session
            .clone()
            .unwrap_or_else(|| self.session(raw, path, key, h));
        if self.agent == Agent::Codex
            && session.title_origin == Some(TitleOrigin::Native)
            && self
                .bound
                .as_ref()
                .is_some_and(|ctx| !ctx.exclusions().is_empty())
        {
            session.title = None;
            session.title_origin = None;
        }
        session.source_updated_at = Some(modified_ms(&metadata));
        let (exec, settings) = self.settings(path, guard.as_ref())?;
        let session_origin = session_origin.or_else(|| exec.then_some(EntryOrigin::System));
        let mut index = options.start_index;
        let mut boundary = None;
        let mut visit = |line: u64, record: &Value, terminated: bool| {
            if !terminated {
                boundary = Some((session.clone(), index));
            }
            update_metadata(&mut session, record);
            let mut items = normalize(self.agent, record);
            assign_source_ids(&record_id(record, line), &mut items);
            for mut item in items {
                if derive {
                    super::derive_title(&mut session, &item);
                }
                item.session = session.key.clone();
                item.index = index;
                origin::apply_session_automated(&mut item, session_origin);
                index += 1;
                emit(item)?;
            }
            Ok(true)
        };
        let recent = recent(&metadata, self.now_ms);
        let mut state = Scan::new(recent && !zst, options.emit_torn);
        if zst {
            scan(
                &mut *decoded(path, &file)?,
                path,
                &mut state,
                None,
                &mut visit,
            )?;
        } else {
            state = state.resumed(offset, options.start_line, options.start_malformed);
            let mut reader = BufReader::new(&file);
            reader
                .seek(SeekFrom::Start(offset))
                .map_err(|e| io(path, e))?;
            scan(&mut reader, path, &mut state, observer, &mut visit)?;
        }
        let (boundary_session, boundary_entries) = if zst {
            (None, None)
        } else {
            let (session, entries) = boundary.unwrap_or_else(|| (session.clone(), index));
            let reusable =
                state.consumed == 0 || header_line.is_none_or(|line| line <= state.lines);
            (reusable.then_some(session), Some(entries))
        };
        let mut diagnostics: Vec<_> = settings.into_iter().collect();
        let mut recheck = state.recheck;
        if let (Some(names), Some(guard)) = (&self.names, &guard) {
            guard.refresh_paths();
            if !guard.hides(names.path()) {
                let lookup = names.lookup(&session.key.id, guard);
                if let Some(title) = lookup.title {
                    session.title = Some(title);
                    session.title_origin = Some(TitleOrigin::Native);
                }
                diagnostics.extend(lookup.diagnostics);
                recheck |= lookup.recheck;
            }
        }
        let malformed = state.reported_malformed();
        if malformed > 0 {
            diagnostics.push(diagnostic(
                self.agent,
                path,
                "malformed_records",
                &format!("{malformed} nonempty records were not valid JSON objects"),
            ));
        }
        Ok(ParsedSession {
            session,
            complete: diagnostics.is_empty(),
            diagnostics,
            recheck,
            consumed: (!zst).then_some(state.consumed),
            lines: (!zst).then_some(state.lines),
            entries: index,
            malformed: state.malformed,
            torn: state.torn,
            boundary_session,
            boundary_entries,
            file_identity: Some(identity),
            companions: Some(companions),
            content_hash: None,
        })
    }
}

/// Parses an uncompressed JSONL transcript of a JSONL agent from `options.start_offset`, without
/// discovery, archives or native title lookup.
///
/// A nonzero offset must follow a newline and not exceed the file length. Without a seed
/// session, a read from a nonzero offset derives no title.
pub fn parse_file_from_offset(
    agent: Agent,
    path: &Path,
    options: &ParseOptions,
    now_ms: Timestamp,
    observer: Option<&mut dyn ParseObserver>,
    emit: &mut dyn FnMut(Entry) -> Result<()>,
) -> Result<ParsedSession> {
    FileReader::standalone(agent, now_ms).parse_offset(path, options, observer, emit)
}

impl FileReader {
    pub(crate) fn for_tail(agent: Agent, ctx: &DiscoveryContext) -> Self {
        Self {
            bound: Some(ctx.clone()),
            shared: ctx.roots.archive.clone(),
            ..Self::standalone(agent, ctx.now_ms)
        }
    }
    pub(crate) fn parse_offset(
        &self,
        path: &Path,
        options: &ParseOptions,
        observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        let agent = self.agent;
        if path.to_str().is_none()
            && self
                .bound
                .as_ref()
                .is_some_and(|ctx| !ctx.exclusions().is_empty())
        {
            return Err(Error::InvalidArgument(
                "guarded transcript path is not UTF-8".into(),
            ));
        }
        if !matches!(
            agent,
            Agent::Claude | Agent::Codex | Agent::Droid | Agent::Pi
        ) {
            return Err(Error::InvalidArgument(format!(
                "{agent} transcripts cannot be read from a byte offset"
            )));
        }
        if compressed(path) {
            return Err(Error::InvalidArgument(
                "compressed transcripts cannot be read from a byte offset".into(),
            ));
        }

        let raw = RawSession {
            key: SessionKey {
                agent,
                id: String::new(),
            },
            source: path.to_string_lossy().into_owned(),
            dependencies: self.dependencies(path),
            fingerprint: super::Fingerprint {
                signature: String::new(),
                title_mark: None,
            },
            snapshot: None,
        };
        self.parse(&raw, options, observer, emit)
    }
}

fn update_metadata(session: &mut Session, record: &Value) {
    for value in [&record["timestamp"], &record["payload"]["timestamp"]] {
        if let Some(ts) = timestamp(value) {
            session.started_at = Some(session.started_at.map_or(ts, |old| old.min(ts)));
            session.updated_at = Some(session.updated_at.map_or(ts, |old| old.max(ts)));
        }
    }
    if session.cwd.is_none() {
        session.cwd = string(record, "cwd").map(PathBuf::from);
    }
    if let Some(branch) = string(record, "gitBranch").or_else(|| string(&record["git"], "branch")) {
        session.branch = Some(branch);
    }
    let kind = record["type"].as_str().unwrap_or("");
    let title = match session.key.agent {
        Agent::Claude => string(record, "customTitle")
            .or_else(|| string(record, "aiTitle"))
            .or_else(|| string(record, "slug")),
        Agent::Droid if kind == "session_start" => string(record, "title"),
        Agent::Pi if matches!(kind, "session" | "session_name" | "session_info") => record["name"]
            .as_str()
            .map(|s| s.replace(['\r', '\n'], " ").trim().to_string()),
        _ => None,
    };
    if let Some(title) = title {
        session.title = (!title.is_empty()).then_some(title);
        session.title_origin = session.title.as_ref().map(|_| TitleOrigin::Native);
    }
}

fn tool_block(value: &Value) -> bool {
    matches!(
        value["type"].as_str(),
        Some(
            "tool_use"
                | "tool_result"
                | "tool-call"
                | "tool-result"
                | "tool_call"
                | "function_call"
                | "function_call_output"
                | "custom_tool_call"
                | "custom_tool_call_output"
                | "toolCall"
                | "toolResult"
        )
    )
}

fn tool_result_block(value: &Value) -> bool {
    matches!(
        value["type"].as_str(),
        Some("tool_result" | "tool-result" | "toolResult")
    )
}

fn repeats_tool_result_block(found: &[Entry], text: &str) -> bool {
    found
        .iter()
        .any(|e| e.searchable == Searchable::ToolResult && e.text.trim() == text.trim())
}

fn codex_tool_output(subtype: &str) -> bool {
    matches!(subtype, "function_call_output" | "custom_tool_call_output")
}

fn tool_result_role(role: &str) -> bool {
    matches!(role, "toolResult" | "tool")
}

fn role_origin(role: &str) -> EntryOrigin {
    match role {
        "user" => EntryOrigin::Human,
        "assistant" | "model" => EntryOrigin::Assistant,
        "system" | "developer" | "summary" | "meta" => EntryOrigin::System,
        role if tool_result_role(role) => EntryOrigin::ToolResult,
        _ => EntryOrigin::Unknown,
    }
}

fn entry(
    agent: Agent,
    role: &str,
    kind: Kind,
    origin: EntryOrigin,
    text: String,
    record: &Value,
) -> Entry {
    Entry {
        session: SessionKey {
            agent,
            id: String::new(),
        },
        index: 0,
        source_id: String::new(),
        timestamp: timestamp(&record["timestamp"]),
        timestamp_raw: string(record, "timestamp"),
        role: role.into(),
        kind,
        origin,
        subtype: None,
        tool_name: None,
        automated: false,
        text,
        searchable: Searchable::Text,
    }
}

struct Part {
    kind: Kind,
    origin: EntryOrigin,
    subtype: Option<String>,
    automated: bool,
    text: String,
    tool_name: Option<String>,
    searchable: Searchable,
}

const fn tool_origin(origin: EntryOrigin) -> bool {
    matches!(origin, EntryOrigin::ToolCall | EntryOrigin::ToolResult)
}

// Merging adjacent tool blocks preserves the source IDs of later entries.
fn mergeable(last: &Entry, part: &Part) -> bool {
    last.kind == part.kind
        && last.subtype == part.subtype
        && last.automated == part.automated
        && (last.origin == part.origin
            || (part.kind == Kind::Tool && tool_origin(last.origin) && tool_origin(part.origin)))
}

fn push_part(
    entries: &mut Vec<Entry>,
    agent: Agent,
    role: &str,
    record: &Value,
    part: Part,
    continuation: bool,
) {
    if let Some(last) = entries.last_mut().filter(|last| mergeable(last, &part)) {
        last.text.push('\n');
        last.text.push_str(&part.text);
        last.tool_name = last.tool_name.take().or(part.tool_name);
        if last.searchable != part.searchable {
            last.searchable = Searchable::Text;
        }
        if last.origin != part.origin {
            last.origin = EntryOrigin::ToolCall;
        }
        return;
    }
    let mut item = entry(agent, role, part.kind, part.origin, part.text, record);
    item.subtype = part.subtype;
    item.automated = part.automated;
    item.tool_name = part.tool_name;
    item.searchable = part.searchable;
    if continuation {
        item.source_id = CONTINUATION.into();
    }
    entries.push(item);
}

/// Turns a message's content blocks into entries, splitting wrapper segments out of user text.
pub(crate) fn content_entries(
    agent: Agent,
    role: &str,
    value: &Value,
    record: &Value,
) -> Vec<Entry> {
    fn collect(agent: Agent, role: &str, value: &Value, record: &Value, entries: &mut Vec<Entry>) {
        if let Value::Array(items) = value {
            for item in items {
                collect(agent, role, item, record, entries);
            }
            return;
        }
        let text = flatten(value);
        if text.trim().is_empty() {
            return;
        }
        let kind = if tool_block(value) {
            Kind::Tool
        } else if matches!(value["type"].as_str(), Some("thinking" | "reasoning")) {
            Kind::Meta
        } else {
            Kind::Message
        };
        if kind == Kind::Message && role == "user" {
            let mut started = false;
            for segment in origin::split_user_text(&text) {
                let part = Part {
                    kind: segment.kind,
                    origin: segment.origin,
                    subtype: segment.subtype,
                    automated: segment.automated,
                    text: segment.text,
                    tool_name: None,
                    searchable: Searchable::Text,
                };
                push_part(entries, agent, role, record, part, started);
                started = true;
            }
            return;
        }
        let part = Part {
            kind,
            origin: match kind {
                Kind::Tool if tool_result_block(value) => EntryOrigin::ToolResult,
                Kind::Tool => EntryOrigin::ToolCall,
                _ => match role_origin(role) {
                    EntryOrigin::Human => EntryOrigin::Unknown,
                    origin => origin,
                },
            },
            subtype: (kind == Kind::Meta).then(|| "reasoning".into()),
            automated: false,
            text,
            tool_name: (kind == Kind::Tool)
                .then(|| string(value, "name").or_else(|| string(value, "tool")))
                .flatten(),
            searchable: if tool_result_block(value) {
                Searchable::ToolResult
            } else {
                Searchable::Text
            },
        };
        push_part(entries, agent, role, record, part, false);
    }
    let mut entries = Vec::new();
    collect(agent, role, value, record, &mut entries);
    entries
}

fn metadata_entries(agent: Agent, record: &Value) -> Vec<Entry> {
    let payload = if agent == Agent::Codex && record["payload"].is_object() {
        &record["payload"]
    } else {
        record
    };
    string(payload, "summary")
        .or_else(|| string(payload, "text"))
        .filter(|text| !text.trim().is_empty())
        .map(|text| {
            let mut item = entry(agent, "meta", Kind::Meta, EntryOrigin::System, text, record);
            item.subtype = string(payload, "type").or_else(|| string(record, "type"));
            vec![item]
        })
        .unwrap_or_default()
}

fn upgradable(item: &Entry) -> bool {
    item.role == "user"
        && (item.origin == EntryOrigin::Human
            || (item.origin == EntryOrigin::Command
                && item.subtype.as_deref() == Some("slash_command")))
}

fn claude_entries(record: &Value) -> Vec<Entry> {
    let agent = Agent::Claude;
    let kind = record["type"].as_str().unwrap_or("unknown");
    let message = &record["message"];
    let attachment = &record["attachment"];
    let queued = kind == "attachment" && attachment["type"] == "queued_command";
    let mut found = if queued {
        content_entries(agent, "user", &attachment["prompt"], record)
    } else {
        content_entries(
            agent,
            kind,
            if message.is_object() {
                &message["content"]
            } else {
                message
            },
            record,
        )
    };
    if let Some(text) = string(record, "toolUseResult").filter(|s| !s.trim().is_empty()) {
        let duplicate = repeats_tool_result_block(&found, &text);
        let mut item = entry(
            agent,
            kind,
            Kind::Tool,
            EntryOrigin::ToolResult,
            text,
            record,
        );
        item.searchable = if duplicate {
            Searchable::Duplicate
        } else {
            Searchable::ToolResult
        };
        found.push(item);
    }
    if found.is_empty()
        && let Some(text) = string(record, "summary").or_else(|| string(record, "text"))
    {
        let mut item = entry(agent, kind, Kind::Meta, EntryOrigin::System, text, record);
        item.subtype = Some(kind.into());
        found.push(item);
    }
    let classified = queued
        .then(|| origin::classify_claude_user_record(attachment))
        .flatten()
        .or_else(|| origin::classify_claude_user_record(record));
    if let Some((origin, subtype, automated)) = classified {
        for item in &mut found {
            item.automated |= automated;
            if upgradable(item) {
                item.origin = origin;
                if let Some(subtype) = subtype {
                    item.subtype = Some(subtype.into());
                }
            }
        }
    }
    found
}

const CODEX_INJECTED: [(&str, &str); 2] = [
    ("<environment_context>", "environment_context"),
    ("<skill>", "skill"),
];

fn codex_injected(text: &str, record: &Value) -> Option<Entry> {
    let text = text.trim();
    let (_, subtype) = CODEX_INJECTED
        .iter()
        .find(|(prefix, _)| text.starts_with(prefix))?;
    let mut item = entry(
        Agent::Codex,
        "user",
        Kind::Meta,
        EntryOrigin::System,
        text.into(),
        record,
    );
    item.subtype = Some((*subtype).into());
    Some(item)
}

fn codex_events(record: &Value) -> Vec<Entry> {
    let mut found = metadata_entries(Agent::Codex, record);
    let reasoning = record["type"] == "event_msg"
        && record["payload"]["type"]
            .as_str()
            .is_some_and(|event| event.starts_with("agent_"));
    if reasoning {
        for item in &mut found {
            item.origin = EntryOrigin::Assistant;
        }
    }
    found
}

fn codex_entries(record: &Value) -> Vec<Entry> {
    let agent = Agent::Codex;
    let kind = record["type"].as_str().unwrap_or("unknown");
    let payload = &record["payload"];
    if kind == "turn_context" {
        return string(payload, "summary")
            .filter(|s| !s.trim().is_empty())
            .map(|text| {
                vec![entry(
                    agent,
                    "summary",
                    Kind::Meta,
                    EntryOrigin::System,
                    text,
                    record,
                )]
            })
            .unwrap_or_default();
    }
    if kind != "response_item" {
        return codex_events(record);
    }
    let subtype = payload["type"].as_str().unwrap_or("response_item");
    let role = payload["role"].as_str().unwrap_or(subtype);
    if matches!(role, "developer" | "system") {
        return Vec::new();
    }
    let joined = |field: &str| {
        [string(payload, "name"), tool_text(&payload[field])]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("\n")
    };
    let (text, origin) = match subtype {
        "function_call" => (joined("arguments"), EntryOrigin::ToolCall),
        "custom_tool_call" => (joined("input"), EntryOrigin::ToolCall),
        output if codex_tool_output(output) => (
            tool_text(&payload["output"]).unwrap_or_default(),
            EntryOrigin::ToolResult,
        ),
        "reasoning" => {
            let text = flatten(&payload["content"]);
            let text = if text.is_empty() {
                flatten(&payload["summary"])
            } else {
                text
            };
            (text, EntryOrigin::Assistant)
        }
        _ => {
            let text = flatten(&payload["content"]);
            if role == "user" && text.trim_start().starts_with("# AGENTS.md instructions") {
                return Vec::new();
            }
            if role == "user"
                && let Some(injected) = codex_injected(&text, record)
            {
                return vec![injected];
            }
            let found = content_entries(agent, role, &payload["content"], record);
            return if found.is_empty() {
                metadata_entries(agent, record)
            } else {
                found
            };
        }
    };
    if text.trim().is_empty() {
        return Vec::new();
    }
    let kind = if subtype == "reasoning" {
        Kind::Meta
    } else {
        Kind::Tool
    };
    let mut item = entry(agent, role, kind, origin, text, record);
    item.subtype = Some(subtype.into());
    item.tool_name = string(payload, "name");
    if codex_tool_output(subtype) {
        item.searchable = Searchable::ToolResult;
    }
    vec![item]
}

fn message_entries(agent: Agent, record: &Value) -> Vec<Entry> {
    let message = &record["message"];
    let role = message["role"].as_str().unwrap_or("message");
    let mut found = content_entries(agent, role, &message["content"], record);
    let automated = string(message, "hookEventName").is_some()
        || message["automated"].as_bool().unwrap_or(false);
    for item in &mut found {
        item.automated |= automated;
        if automated && upgradable(item) {
            item.origin = EntryOrigin::System;
        }
    }
    if tool_result_role(role) {
        for item in &mut found {
            item.kind = Kind::Tool;
            item.origin = EntryOrigin::ToolResult;
            item.tool_name = string(message, "toolName");
            item.searchable = Searchable::ToolResult;
        }
    }
    found
}

fn normalize(agent: Agent, record: &Value) -> Vec<Entry> {
    let kind = record["type"].as_str().unwrap_or("unknown");
    match agent {
        Agent::Claude => claude_entries(record),
        Agent::Codex => codex_entries(record),
        Agent::Droid | Agent::Pi if kind == "message" && record["message"].is_object() => {
            message_entries(agent, record)
        }
        _ => metadata_entries(agent, record),
    }
}

#[cfg(test)]
mod guarded_tests {
    use super::*;
    use crate::{
        Exclusions, TailCursor, discover_agent, locate_session, read_from_offset_in, read_raw,
        resolve_roots,
    };

    #[test]
    fn path_checks_precede_every_open_even_with_stale_dependencies() {
        let home = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0);
        let path = ctx.roots.droid_sessions.join("session.jsonl");
        let settings = path.with_extension("settings.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"type":"session_start","id":"other"}"#).unwrap();
        fs::write(&settings, "{}").unwrap();
        let mut raw = discover_agent(&ctx, Agent::Droid)
            .unwrap()
            .sessions
            .remove(0);
        read_raw(&ctx, &raw).unwrap();
        assert_eq!(
            scan::OPENED.take(),
            [path.clone(), path.clone(), settings.clone()]
        );
        raw.dependencies.clear();
        for list in [
            Exclusions::new(BTreeSet::new(), [path.clone()]).unwrap(),
            Exclusions::new(BTreeSet::new(), [settings]).unwrap(),
            Exclusions::new(
                BTreeSet::from([SessionKey {
                    agent: Agent::Droid,
                    id: "session".into(),
                }]),
                [],
            )
            .unwrap(),
        ] {
            let held = ctx.clone().with_exclusions(list);
            assert!(
                discover_agent(&held, Agent::Droid)
                    .unwrap()
                    .sessions
                    .is_empty()
            );
            assert!(locate_session(&held, &raw.key).unwrap().raw.is_none());
            assert!(matches!(read_raw(&held, &raw), Err(Error::Excluded(_))));
            assert!(matches!(
                read_from_offset_in(&held, Agent::Droid, &path, &TailCursor::default(), None),
                Err(Error::Excluded(_))
            ));
            assert!(FileReader::new(Agent::Droid, &held).drifted(&raw));
            assert_eq!(scan::OPENED.take(), Vec::<PathBuf>::new());
        }
    }

    #[test]
    fn known_key_and_explicit_key_stop_before_open() {
        struct Known(KnownSource);
        impl DiscoveryLookup for Known {
            fn known(&self, _: &str) -> Option<KnownSource> {
                Some(self.0.clone())
            }
        }
        let home = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0);
        let path = ctx.roots.pi_sessions.join("renamed.jsonl");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"type":"session","id":"hidden"}"#).unwrap();
        let raw = discover_agent(&ctx, Agent::Pi).unwrap().sessions.remove(0);
        assert_eq!(scan::OPENED.take(), std::slice::from_ref(&path));
        let list = Exclusions::new(BTreeSet::from([raw.key.clone()]), []).unwrap();
        let ctx = ctx.with_exclusions(list.clone());
        let known = Known(KnownSource {
            key: raw.key.clone(),
            dependencies: raw.dependencies,
            fingerprint: raw.fingerprint,
        });
        let reader = FileReader::new(Agent::Pi, &ctx);
        let found = reader.inventory(&ctx, Some(&known), None).unwrap();
        assert_eq!(found.matches.entries, list);
        assert!(found.discovery.sessions.is_empty());
        let located = locate_session(&ctx, &raw.key).unwrap();
        assert!(located.complete && located.raw.is_none());
        assert_eq!(located.advisories[0].code, "sessions_excluded");
        assert_eq!(scan::OPENED.take(), Vec::<PathBuf>::new());
        fs::write(&path, r#"{"type":"session","id":"replacement"}"#).unwrap();
        let changed = reader.inventory(&ctx, Some(&known), None).unwrap();
        assert_eq!(changed.discovery.sessions[0].key.id, "replacement");
        assert!(changed.matches.entries.is_empty());
        assert_eq!(scan::OPENED.take(), [path]);
        let wrong = "codex:replacement".parse().unwrap();
        let found = reader.inventory(&ctx, None, Some(&wrong)).unwrap();
        assert!(found.discovery.sessions.is_empty());
        assert_eq!(scan::OPENED.take(), Vec::<PathBuf>::new());
    }

    #[test]
    fn targeted_lookup_opens_named_and_known_candidates_only() {
        struct Known(PathBuf, KnownSource);
        impl DiscoveryLookup for Known {
            fn known(&self, source: &str) -> Option<KnownSource> {
                (Path::new(source) == self.0).then(|| self.1.clone())
            }
        }
        let home = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0);
        let named = ctx.roots.pi_sessions.join("target.jsonl");
        let renamed = named.with_file_name("renamed.jsonl");
        let other = named.with_file_name("other.jsonl");
        fs::create_dir_all(named.parent().unwrap()).unwrap();
        let start = std::time::SystemTime::now();
        for (age, (path, id)) in
            (1..).zip([(&named, "target"), (&renamed, "target"), (&other, "other")])
        {
            fs::write(path, format!(r#"{{"type":"session","id":"{id}"}}"#)).unwrap();
            let file = File::options().write(true).open(path).unwrap();
            file.set_modified(start + std::time::Duration::from_secs(age))
                .unwrap();
        }
        let key: SessionKey = "pi:target".parse().unwrap();
        let reader = FileReader::new(Agent::Pi, &ctx);
        let locate = |lookup: Option<&dyn DiscoveryLookup>| {
            let found = reader.inventory(&ctx, lookup, Some(&key)).unwrap();
            (
                found.discovery.sessions[0].source.clone(),
                scan::OPENED.take(),
            )
        };
        assert_eq!(
            locate(None),
            (named.to_string_lossy().into(), vec![named.clone()])
        );
        let stale = KnownSource {
            key: key.clone(),
            dependencies: vec![renamed.clone()],
            fingerprint: fingerprint(std::slice::from_ref(&other)).unwrap(),
        };
        assert_eq!(
            locate(Some(&Known(renamed.clone(), stale))),
            (
                renamed.to_string_lossy().into(),
                vec![renamed.clone(), named.clone()]
            )
        );
        fs::remove_file(&named).unwrap();
        assert_eq!(
            locate(None),
            (renamed.to_string_lossy().into(), vec![other, renamed])
        );
    }

    #[test]
    fn antigravity_companions_protect_archive_probes_and_cached_rows() {
        let home = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0);
        let archive = ctx.roots.archive.as_ref().unwrap();
        let path = archive.join("antigravity/child.jsonl");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            r#"{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT"}"#,
        )
        .unwrap();
        let raw = discover_agent(&ctx, Agent::Antigravity)
            .unwrap()
            .sessions
            .remove(0);
        assert_eq!(raw.dependencies, std::slice::from_ref(&path));
        assert!(scan::OPENED.take().contains(&path));
        for companion in ["annotations/child.pbtxt", "conversations/child.db-wal"] {
            let list = Exclusions::new(
                BTreeSet::new(),
                [ctx.roots.antigravity_data.join(companion)],
            )
            .unwrap();
            assert_eq!(
                list.matching(&ctx.roots, home.path(), &raw.key, &raw.dependencies),
                list
            );
            let held = ctx.clone().with_exclusions(list);
            let found = crate::discover(&held).unwrap();
            assert!(found.sessions.is_empty());
            assert!(!scan::OPENED.take().contains(&path));
        }
    }

    #[test]
    fn a_cached_workflow_parent_cannot_hide_a_listed_child_identity() {
        struct Known(KnownSource);
        impl DiscoveryLookup for Known {
            fn known(&self, _: &str) -> Option<KnownSource> {
                Some(self.0.clone())
            }
        }
        let home = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0);
        let path = ctx
            .roots
            .claude_projects
            .join("parent/subagents/workflows/step.jsonl");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            r#"{"type":"user","agentId":"hidden","sessionId":"parent"}"#,
        )
        .unwrap();
        let raw = discover_agent(&ctx, Agent::Claude)
            .unwrap()
            .sessions
            .remove(0);
        let known = Known(KnownSource {
            key: "claude:parent".parse().unwrap(),
            dependencies: raw.dependencies,
            fingerprint: raw.fingerprint,
        });
        let list = Exclusions::new(BTreeSet::from([raw.key]), []).unwrap();
        let ctx = ctx.with_exclusions(list.clone());
        let reader = FileReader::new(Agent::Claude, &ctx);
        let found = reader.inventory(&ctx, Some(&known), None).unwrap();
        assert_eq!(found.matches.entries, list);
        assert!(found.discovery.sessions.is_empty());
    }

    #[test]
    fn an_unrelated_listed_id_keeps_the_cached_identity_of_a_named_file() {
        struct Known(KnownSource);
        impl DiscoveryLookup for Known {
            fn known(&self, _: &str) -> Option<KnownSource> {
                Some(self.0.clone())
            }
        }
        let home = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0);
        let path = ctx.roots.claude_projects.join("project/kept.jsonl");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"type":"user","sessionId":"kept"}"#).unwrap();
        let raw = discover_agent(&ctx, Agent::Claude)
            .unwrap()
            .sessions
            .remove(0);
        let known = Known(KnownSource {
            key: raw.key.clone(),
            dependencies: raw.dependencies,
            fingerprint: raw.fingerprint,
        });
        let list = Exclusions::new(BTreeSet::from(["claude:other".parse().unwrap()]), []).unwrap();
        let ctx = ctx.with_exclusions(list);
        let reader = FileReader::new(Agent::Claude, &ctx);
        scan::OPENED.take();
        let found = reader.inventory(&ctx, Some(&known), None).unwrap();
        assert_eq!(scan::OPENED.take(), Vec::<PathBuf>::new());
        assert_eq!(found.discovery.sessions[0].key, raw.key);
    }

    #[test]
    fn archive_probes_skip_a_transcript_with_a_listed_companion() {
        let home = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0);
        let archive = ctx.roots.archive.as_ref().unwrap();
        let droid = archive.join("session.jsonl");
        let settings = droid.with_extension("settings.json");
        let cursor = archive.join("chat.jsonl");
        let store = cursor.with_extension("").join("store.db");
        fs::create_dir_all(store.parent().unwrap()).unwrap();
        fs::write(&droid, r#"{"type":"session_start","id":"session"}"#).unwrap();
        fs::write(&settings, "{}").unwrap();
        fs::write(&cursor, r#"{"role":"user","message":{"content":"prompt"}}"#).unwrap();
        fs::write(&store, "unreadable").unwrap();
        let list = Exclusions::new(BTreeSet::new(), [settings, store]).unwrap();
        let ctx = ctx.with_exclusions(list.clone());
        for agent in [Agent::Claude, Agent::Codex, Agent::Pi, Agent::Droid] {
            let found = FileReader::new(agent, &ctx)
                .inventory(&ctx, None, None)
                .unwrap();
            assert_eq!(found.matches.entries, list);
            assert!(found.discovery.sessions.is_empty());
            assert!(matches!(
                read_from_offset_in(&ctx, agent, &droid, &TailCursor::default(), None),
                Err(Error::Excluded(_))
            ));
        }
        assert_eq!(scan::OPENED.take(), Vec::<PathBuf>::new());
    }

    #[test]
    fn archive_probes_skip_missing_listed_companions_before_format_detection() {
        let home = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0);
        let archive = ctx.roots.archive.as_ref().unwrap();
        fs::create_dir_all(archive).unwrap();
        let hidden = archive.join("chat.jsonl");
        let neighbor = archive.join("neighbor.jsonl");
        fs::write(&hidden, r#"{"role":"user","message":{"content":"hidden"}}"#).unwrap();
        fs::write(
            &neighbor,
            r#"{"type":"user","sessionId":"neighbor","message":"shown"}"#,
        )
        .unwrap();
        let chat = hidden.with_extension("");
        for path in [
            chat.join("meta.json"),
            chat.join("store.db-wal"),
            chat.clone(),
        ] {
            let list = Exclusions::new(BTreeSet::new(), [path]).unwrap();
            let held = ctx.clone().with_exclusions(list.clone());
            let found = FileReader::new(Agent::Claude, &held)
                .inventory(&held, None, None)
                .unwrap();
            assert_eq!(found.matches.entries, list);
            assert_eq!(found.discovery.sessions[0].key.id, "neighbor");
            let opened = scan::OPENED.take();
            assert!(opened.contains(&neighbor));
            assert!(!opened.contains(&hidden));
        }
    }

    #[test]
    fn droid_settings_rechecks_after_inode_replacement() {
        let home = tempfile::tempdir().unwrap();
        let droid = home.path().join("session.jsonl");
        let settings = home.path().join("session.settings.json");
        let held = home.path().join("held.json");
        fs::write(&droid, b"{}\n").unwrap();
        fs::write(&settings, b"{}\n").unwrap();
        fs::write(&held, b"{}\n").unwrap();

        let exclusions = Exclusions::new(BTreeSet::new(), [held.clone()]).unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0)
            .with_exclusions(exclusions.clone());
        let guard = Guard::new(&ctx).unwrap();
        assert!(!guard.hides(&settings));

        fs::rename(&held, &settings).unwrap();
        assert!(matches!(
            FileReader::new(Agent::Droid, &ctx).settings(&droid, Some(&guard)),
            Err(Error::Excluded(entries)) if entries == exclusions
        ));
    }
}
