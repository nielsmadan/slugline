//! Native `conversations/<id>.db` rows define Antigravity steps.
//! Matching exports supply missing text or replace an unavailable database.

mod discovery;
mod lineage;
mod metadata;
mod native;
mod proto;
mod records;
mod steps;

use super::{
    Discovery, DiscoveryLookup, FileIdentity, Fingerprint, ParseObserver, ParseOptions,
    ParsedSession, PrivateSnapshot, RawSession, Source,
    jsonl::{
        ArchiveKind, archive_kind, compressed, newline_before, rejected,
        scan::{Scan, modified_ms, open_regular, recent, scan},
        validate,
    },
    sqlite, valid_id,
    value::{diagnostic, fingerprint, io},
};
use crate::{
    Agent, Diagnostic, DiscoveryContext, Entry, EntryOrigin, Error, Result, Session, SessionKey,
    Timestamp, TitleOrigin,
};
use crate::{exclude::Guard, sources::Inventory};
use discovery::{Policy, ReadGuard, legacy};
pub(crate) use discovery::{brain_dir, export_paths, local_paths, top_level_paths};
pub(crate) use lineage::{Lineage, visible_lineage};
use metadata::{
    Annotation, Summary, malformed_metadata, needs_recheck, read_annotation, read_summary,
    resolve_cwd, snapshot_summaries, workspace_mapping_files,
};
pub(crate) use metadata::{IndexedParents, indexed_parents};
use records::Emitter;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufReader, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use steps::Logs;

const STORE_ENUMERATION: &str = "Required session store could not be enumerated";
const SESSION_METADATA: &str = "Session metadata could not be read";
const NATIVE_ENUMERATION: &str = "Antigravity native conversations could not be enumerated";
const NATIVE_UNREAD: &str = "Antigravity native conversation could not be read";

/// Reads Antigravity CLI conversations and metadata. Outside indexing, `Source::parse` supports
/// byte offsets for export-only sessions. Native databases require whole reads.
pub struct Antigravity {
    staging: Option<PathBuf>,
    bound: DiscoveryContext,
    memo: std::sync::Mutex<Option<discovery::Memo>>,
}

impl Antigravity {
    pub fn new(ctx: &DiscoveryContext) -> Self {
        Self {
            staging: None,
            bound: ctx.clone(),
            memo: std::sync::Mutex::default(),
        }
    }

    /// Takes database snapshots inside `staging`, a private `0700` directory.
    pub(crate) fn with_staging(ctx: &DiscoveryContext, staging: &Path) -> Self {
        Self {
            staging: Some(staging.into()),
            bound: ctx.clone(),
            memo: std::sync::Mutex::default(),
        }
    }

    fn archived(&self, path: &Path) -> bool {
        self.bound
            .roots
            .archive
            .as_ref()
            .is_some_and(|a| path.starts_with(a))
    }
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

fn unavailable(path: &Path, message: &str) -> Diagnostic {
    diagnostic(Agent::Antigravity, path, "source_unavailable", message)
}

fn malformed_records(path: &Path, message: &str) -> Diagnostic {
    diagnostic(Agent::Antigravity, path, "malformed_records", message)
}

fn check_regular_dir(path: &Path) -> std::result::Result<bool, Diagnostic> {
    match fs::symlink_metadata(path.components().as_path()) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(unavailable(
            path,
            "Antigravity directory is not a regular directory",
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(unavailable(
            path,
            "Antigravity directory metadata could not be read",
        )),
    }
}

fn pick_transcript(logs: &Path, diagnostics: &mut Vec<Diagnostic>) -> Option<PathBuf> {
    for name in ["transcript_full.jsonl", "transcript.jsonl"] {
        let candidate = logs.join(name);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.is_file() => return Some(candidate),
            Ok(_) => diagnostics.push(unavailable(
                &candidate,
                "Antigravity transcript is not a regular file",
            )),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => diagnostics.push(unavailable(
                &candidate,
                "Antigravity transcript metadata could not be read",
            )),
        }
    }
    None
}

fn walk_archive(policy: &Policy, root: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    let meta = fs::symlink_metadata(root).map_err(|e| io(root, e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Error::InvalidArgument(
            "archive root is not a regular directory".into(),
        ));
    }
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| io(&dir, e))? {
            let entry = entry.map_err(|e| io(&dir, e))?;
            let path = entry.path();
            if policy.guard.hides(&path) {
                continue;
            }
            let ty = entry.file_type().map_err(|e| io(&path, e))?;
            if ty.is_dir() {
                dirs.push(path);
            } else if ty.is_file()
                && path.extension().is_some_and(|ext| ext == "jsonl")
                && !policy.skip_file(&path)
            {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(())
}

pub(crate) fn session_id_from_path(path: &Path) -> String {
    if let Some(logs) = path.parent()
        && logs.file_name().is_some_and(|n| n == "logs")
        && let Some(sysgen) = logs.parent()
        && sysgen.file_name().is_some_and(|n| n == ".system_generated")
        && let Some(dir) = sysgen.parent()
        && let Some(id) = dir.file_name()
        && !id.is_empty()
    {
        return id.to_string_lossy().into_owned();
    }
    path.file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn modified_ns(path: &Path) -> Result<i128> {
    let meta = fs::symlink_metadata(path).map_err(|e| io(path, e))?;
    if !meta.is_file() {
        return Err(Error::InvalidArgument(
            "transcript must be a regular file".into(),
        ));
    }
    Ok(i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()))
}

#[derive(Default)]
struct Dependencies {
    metadata: Metadata,
    transcript: Option<PathBuf>,
    annotation: Option<PathBuf>,
    native: Option<PathBuf>,
    native_snapshot: Option<Arc<PrivateSnapshot>>,
    lineage: Option<Lineage>,
    lineage_failure: Option<Diagnostic>,
    legacy: Option<PathBuf>,
    local: Vec<PathBuf>,
    live: bool,
}

fn native_database(root: &Path, id: &str) -> PathBuf {
    root.join("conversations").join(format!("{id}.db"))
}

fn export_logs(root: &Path, id: &str) -> PathBuf {
    root.join("brain")
        .join(id)
        .join(".system_generated")
        .join("logs")
}

impl Dependencies {
    fn standalone(path: &Path) -> Self {
        Self {
            transcript: Some(path.to_owned()),
            ..Self::default()
        }
    }
}

#[derive(Default, Clone)]
struct Metadata {
    fallback: Option<PathBuf>,
    mapping_diagnostics: Vec<Diagnostic>,
    annotation: Annotation,
    summary: Summary,
    diagnostics: Vec<Diagnostic>,
    recheck: bool,
}

struct NativeFailure {
    diagnostic: Diagnostic,
    transient: bool,
}

impl NativeFailure {
    fn new(database: &Path, message: &str, transient: bool) -> Self {
        Self {
            diagnostic: unavailable(database, message),
            transient,
        }
    }
}

enum NativeOpenError {
    Excluded(Error),
    Changed(Error),
    Unavailable(NativeFailure),
}

fn open_native(
    guard: &Guard,
    database: &Path,
    staging: Option<&Path>,
    retained: Option<&Arc<PrivateSnapshot>>,
) -> std::result::Result<(Arc<PrivateSnapshot>, rusqlite::Connection), NativeOpenError> {
    let unavailable = |transient| {
        NativeOpenError::Unavailable(NativeFailure::new(database, NATIVE_UNREAD, transient))
    };
    let snapshot = if let Some(snapshot) = retained {
        guard.refresh_paths();
        if sqlite::hidden_store(guard, database, staging) {
            return Err(NativeOpenError::Excluded(guard.excluded()));
        }
        Arc::clone(snapshot)
    } else {
        sqlite::guarded_snapshot(database, staging, guard)
            .map_err(|err| match err {
                Error::Excluded(_) => NativeOpenError::Excluded(err),
                err if sqlite::transient_change(&err) => NativeOpenError::Changed(err),
                _ => unavailable(true),
            })?
            .0
    };
    let connection = sqlite::open(&snapshot).map_err(|_| unavailable(false))?;
    Ok((snapshot, connection))
}

fn unsupported_transcript(path: &Path, message: &str) -> Diagnostic {
    diagnostic(Agent::Antigravity, path, "unsupported_transcript", message)
}

enum Native<'a> {
    Absent,
    Readable(&'a Path),
    Unreadable(NativeFailure),
}

fn native_state(deps: &Dependencies) -> Native<'_> {
    let Some(database) = deps.native.as_deref() else {
        return Native::Absent;
    };
    match fs::symlink_metadata(database) {
        Ok(meta) if meta.is_file() => Native::Readable(database),
        Ok(_) => Native::Unreadable(NativeFailure::new(
            database,
            "Antigravity native conversation is not a regular file",
            false,
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Native::Absent,
        Err(_) => Native::Unreadable(NativeFailure::new(
            database,
            "Antigravity native conversation metadata could not be read",
            true,
        )),
    }
}

#[derive(Clone, Copy, Default)]
struct Counts {
    entries: u64,
    malformed: u64,
}

const fn whole_read(
    session: Session,
    diagnostics: Vec<Diagnostic>,
    recheck: bool,
    counts: Counts,
) -> ParsedSession {
    ParsedSession {
        session,
        complete: diagnostics.is_empty(),
        diagnostics,
        recheck,
        consumed: None,
        lines: None,
        entries: counts.entries,
        malformed: counts.malformed,
        torn: false,
        boundary_session: None,
        boundary_entries: None,
        file_identity: None,
        companions: None,
        content_hash: None,
    }
}

struct ParseGuard<'a> {
    policy: &'a Policy<'a>,
    before: Option<&'a mut ReadGuard>,
}

#[derive(Clone, Copy)]
struct NativeSource<'a> {
    raw: &'a RawSession,
    deps: &'a Dependencies,
    id: &'a str,
    database: &'a Path,
}

struct Prepared {
    session: Session,
    origin: Option<EntryOrigin>,
    step_count: Option<u64>,
    diagnostics: Vec<Diagnostic>,
    recheck: bool,
}

impl Antigravity {
    fn session(
        &self,
        key: SessionKey,
        raw: &RawSession,
        annotation: Annotation,
        summary: Summary,
        cwd: Option<PathBuf>,
    ) -> Session {
        let native_title = annotation.title.or(summary.title);
        Session {
            key,
            title_origin: native_title.as_ref().map(|_| TitleOrigin::Native),
            title: native_title,
            source_updated_at: summary.modified,
            cwd,
            branch: None,
            started_at: None,
            updated_at: None,
            parent: summary.parent.map(|pid| SessionKey {
                agent: Agent::Antigravity,
                id: pid,
            }),
            source: raw.source.clone(),
            archived: self.archived(Path::new(&raw.source))
                || if self.bound.indexing {
                    annotation.archived.unwrap_or(summary.archived)
                } else {
                    annotation.archived.unwrap_or_default() || summary.archived
                },
        }
    }

    fn prepare(
        &self,
        raw: &RawSession,
        deps: &Dependencies,
        id: &str,
        seed: Option<Session>,
        native_cwd: impl FnOnce() -> std::result::Result<Option<PathBuf>, Diagnostic>,
    ) -> Prepared {
        let Metadata {
            annotation,
            mut summary,
            mut diagnostics,
            fallback,
            mapping_diagnostics,
            mut recheck,
        } = deps.metadata.clone();
        if let Some(lineage) = &deps.lineage {
            summary.parent.clone_from(&lineage.parent);
            if summary.parent.is_some() {
                summary.subagent = Some(EntryOrigin::Subagent);
            }
        }
        let origin = summary.subagent;
        let step_count = summary.step_count;
        let session = match seed {
            Some(seed) if self.bound.exclusions().is_empty() => seed,
            seed => {
                let (cwd, cwd_diagnostics) =
                    resolve_cwd(&summary, native_cwd, || (fallback, mapping_diagnostics));
                recheck |= needs_recheck(&cwd_diagnostics);
                diagnostics.extend(cwd_diagnostics);
                let key = SessionKey {
                    agent: Agent::Antigravity,
                    id: id.to_owned(),
                };
                let mut session = self.session(key, raw, annotation, summary, cwd);
                if let Some(seed) = seed {
                    session.started_at = seed.started_at;
                    session.updated_at = seed.updated_at;
                    if session.title.is_none() && seed.title_origin == Some(TitleOrigin::Derived) {
                        session.title = seed.title;
                        session.title_origin = seed.title_origin;
                    }
                }
                session
            }
        };
        Prepared {
            session,
            origin,
            step_count,
            diagnostics,
            recheck,
        }
    }

    fn unreadable(
        &self,
        raw: &RawSession,
        deps: &Dependencies,
        id: &str,
        failure: NativeFailure,
    ) -> ParsedSession {
        let mut prepared = self.prepare(raw, deps, id, None, || Ok(None));
        prepared.diagnostics.push(failure.diagnostic);
        whole_read(
            prepared.session,
            prepared.diagnostics,
            prepared.recheck || failure.transient,
            Counts::default(),
        )
    }

    fn prepare_native(
        &self,
        raw: &RawSession,
        deps: &Dependencies,
        database: &Path,
        connection: &rusqlite::Connection,
        id: &str,
    ) -> Prepared {
        let summary = &deps.metadata.summary;
        let needs_parent = summary.parent.is_none() && deps.lineage.is_none();
        let trajectory = if needs_parent || summary.cwd.is_none() {
            let fields: &[u32] = if !needs_parent {
                &[1, 7]
            } else if summary.cwd.is_some() {
                &[5, 6]
            } else {
                &[1, 5, 6, 7]
            };
            native::trajectory(connection, fields, |message| {
                let lineage = if needs_parent {
                    Lineage::decode(id, message)?
                } else {
                    Lineage::default()
                };
                let workspace = if summary.cwd.is_none() {
                    native::workspace(message)
                } else {
                    Ok(None)
                };
                Ok((lineage, workspace))
            })
        } else {
            Ok(None)
        };
        let malformed = trajectory.is_err();
        let (lineage, workspace) = match trajectory {
            Ok(Some((lineage, workspace))) => (lineage, workspace),
            Ok(None) | Err(_) => (Lineage::default(), Ok(None)),
        };
        let mut prepared = self.prepare(raw, deps, id, None, || {
            workspace.map_err(|_| {
                malformed_metadata(
                    database,
                    "Antigravity native workspace could not be decoded",
                )
            })
        });
        if malformed {
            prepared.diagnostics.push(malformed_metadata(
                database,
                "Antigravity trajectory metadata could not be decoded",
            ));
        }
        if let Some(parent) = lineage.parent {
            prepared.session.parent = Some(SessionKey {
                agent: Agent::Antigravity,
                id: parent,
            });
            prepared.origin = Some(EntryOrigin::Subagent);
        }
        prepared
    }

    fn parse_native(
        &self,
        guard: ParseGuard<'_>,
        source: NativeSource<'_>,
        connection: &rusqlite::Connection,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        let (raw, deps, id, database) = (source.raw, source.deps, source.id, source.database);
        let transaction = connection.unchecked_transaction()?;
        let Prepared {
            mut session,
            origin,
            step_count,
            mut diagnostics,
            recheck,
        } = self.prepare_native(raw, deps, database, &transaction, id);
        if !guard.policy.guard.exclusions().is_empty() {
            guard.policy.guard.refresh_paths();
            guard.policy.checked(raw)?;
        }
        let mut logs = Logs::read(deps, self.bound.now_ms);
        diagnostics.extend(logs.diagnostics());
        guard
            .policy
            .recheck_before_emit(raw, guard.before, session.cwd.as_deref())?;
        session.source_updated_at = session.source_updated_at.max(
            deps.transcript
                .iter()
                .cloned()
                .chain(sqlite::dependencies(database))
                .filter_map(|dependency| fs::symlink_metadata(dependency).ok())
                .filter(fs::Metadata::is_file)
                .map(|meta| modified_ms(&meta))
                .max(),
        );
        let mut emitter = Emitter {
            origin,
            derive_title: true,
            index: 0,
        };
        let read = native::read(&transaction, &mut logs, &mut |step| {
            emitter.step(&mut session, step, self.bound.indexing, emit)
        })?;
        let malformed = read.malformed.total();
        if malformed != 0 {
            let details = read.malformed.summary();
            let message = if self.bound.indexing {
                format!(
                    "Could not decode {malformed} malformed Antigravity native steps: {details}"
                )
            } else {
                format!("{malformed} Antigravity native steps could not be decoded: {details}")
            };
            diagnostics.push(malformed_records(database, &message));
        }
        if read.malformed_tool_metadata != 0 {
            diagnostics.push(malformed_metadata(
                database,
                &format!(
                    "Antigravity native tool metadata could not be decoded for {} steps",
                    read.malformed_tool_metadata
                ),
            ));
        }
        let unverified = read.unverified.total();
        if unverified != 0 {
            let details = read.unverified.summary();
            let message = if self.bound.indexing {
                format!("Could not fully verify {unverified} Antigravity native steps: {details}")
            } else {
                format!(
                    "{unverified} Antigravity native steps could not be fully verified: {details}"
                )
            };
            diagnostics.push(unsupported_transcript(database, &message));
        }
        if read.gaps || step_count.is_some_and(|count| count > read.count) {
            diagnostics.push(unsupported_transcript(
                database,
                if self.bound.indexing {
                    "Antigravity native step membership differs from the expected trajectory"
                } else {
                    "Antigravity native steps differ from the recorded trajectory"
                },
            ));
        }
        Ok(whole_read(
            session,
            diagnostics,
            logs.recheck() || recheck,
            Counts {
                entries: emitter.index,
                malformed: malformed + logs.malformed(),
            },
        ))
    }

    fn parse_impl(
        &self,
        guard: ParseGuard<'_>,
        mut deps: Dependencies,
        raw: &RawSession,
        options: &ParseOptions,
        observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<(ParsedSession, bool)> {
        let path = deps
            .transcript
            .as_deref()
            .unwrap_or_else(|| Path::new(&raw.source));
        validate(options, path)?;
        let id = if raw.key.id.is_empty() {
            session_id_from_path(path)
        } else {
            raw.key.id.clone()
        };
        let native_failure = match native_state(&deps) {
            Native::Absent => None,
            Native::Unreadable(failure) => Some(failure),
            Native::Readable(database) => {
                if options.guard.is_some() {
                    return Err(Error::ResumeRejected);
                }
                sqlite::require_full_read(Agent::Antigravity, options)?;
                match open_native(
                    &guard.policy.guard,
                    database,
                    self.staging.as_deref(),
                    deps.native_snapshot.as_ref(),
                ) {
                    Ok((_snapshot, connection)) if native::check(&connection).is_ok() => {
                        let source = NativeSource {
                            raw,
                            deps: &deps,
                            id: &id,
                            database,
                        };
                        return self
                            .parse_native(guard, source, &connection, emit)
                            .map(|parsed| (parsed, true));
                    }
                    Ok((_snapshot, connection)) => {
                        let failure = NativeFailure::new(database, NATIVE_UNREAD, false);
                        if deps.lineage.is_none() && deps.metadata.summary.parent.is_none() {
                            deps.lineage = Lineage::read(&connection, &id).ok();
                        }
                        Some(failure)
                    }
                    Err(NativeOpenError::Excluded(err) | NativeOpenError::Changed(err)) => {
                        return Err(err);
                    }
                    Err(NativeOpenError::Unavailable(failure)) => Some(failure),
                }
            }
        };
        let Some(failure) = native_failure else {
            return self
                .parse_export(raw, &deps, &id, options, observer, emit)
                .map(|parsed| (parsed, false));
        };
        if !guard.policy.guard.exclusions().is_empty() {
            guard.policy.guard.refresh_paths();
            guard.policy.checked(raw)?;
        }
        if deps.transcript.is_none() {
            return Ok((self.unreadable(raw, &deps, &id, failure), false));
        }
        let mut parsed = self.parse_export(raw, &deps, &id, options, observer, emit)?;
        parsed.diagnostics.push(failure.diagnostic);
        parsed.complete = false;
        parsed.recheck |= failure.transient;
        Ok((parsed, false))
    }

    fn parse_legacy(
        &self,
        raw: &RawSession,
        deps: &Dependencies,
        id: &str,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        let Prepared {
            mut session,
            origin,
            step_count,
            mut diagnostics,
            recheck,
        } = self.prepare(raw, deps, id, None, || Ok(None));
        let mut logs = Logs::read(deps, self.bound.now_ms);
        diagnostics.extend(logs.diagnostics());
        let mut emitter = Emitter {
            origin,
            derive_title: true,
            index: 0,
        };
        if !logs.legacy(step_count, &mut |step| {
            emitter.step(&mut session, step, true, emit)
        })? {
            diagnostics.push(unsupported_transcript(
                &legacy(&self.bound.roots.antigravity_data, id),
                "Antigravity conversation has incomplete or unverified transcript coverage",
            ));
        }
        Ok(whole_read(
            session,
            diagnostics,
            recheck || logs.recheck(),
            Counts {
                entries: emitter.index,
                malformed: logs.malformed(),
            },
        ))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Keep the single pass over one open file together"
    )]
    fn parse_export(
        &self,
        raw: &RawSession,
        deps: &Dependencies,
        id: &str,
        options: &ParseOptions,
        mut observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        if self.bound.indexing && deps.live {
            return self.parse_legacy(raw, deps, id, emit);
        }
        let path = deps.transcript.as_deref().ok_or_else(|| {
            Error::InvalidArgument("Antigravity transcript is unavailable".into())
        })?;
        let offset = options.start_offset;
        let mut file = open_regular(path)?;
        let key = SessionKey {
            agent: Agent::Antigravity,
            id: id.to_owned(),
        };
        let metadata = file.metadata().map_err(|e| io(path, e))?;
        let identity = FileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        // Including `conversation_summaries.db` would reject resumes after unrelated updates.
        let companions = if let Some(annotation) = &deps.annotation
            && deps.local.contains(annotation)
        {
            fingerprint(std::slice::from_ref(annotation))?.signature
        } else {
            String::new()
        };
        if options.guard.as_ref().is_some_and(|guard| {
            guard.key != key || guard.identity != identity || guard.companions != companions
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
        if options.seed_session.as_ref().is_some_and(|seed| {
            seed.key != key || (!self.bound.exclusions().is_empty() && seed.source != raw.source)
        }) {
            return Err(Error::ResumeRejected);
        }
        if let Some(observer) = observer.as_deref_mut() {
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

        let Prepared {
            mut session,
            origin: session_origin,
            step_count,
            mut diagnostics,
            recheck: metadata_recheck,
        } = self.prepare(raw, deps, id, options.seed_session.clone(), || Ok(None));
        let expected_steps = step_count.filter(|_| offset == 0);
        session.source_updated_at = session.source_updated_at.max(Some(modified_ms(&metadata)));
        let mut emitter = Emitter {
            origin: session_origin,
            derive_title: offset == 0 || options.seed_session.is_some(),
            index: options.start_index,
        };
        let mut boundary = None;
        let mut clipped = 0_u64;
        let mut seen_steps = BTreeSet::new();
        let mut visit = |line: u64, record: &Value, terminated: bool| {
            if !terminated {
                boundary = Some((session.clone(), emitter.index));
            }
            if record["truncated_fields"]
                .as_array()
                .is_some_and(|fields| !fields.is_empty())
            {
                clipped += 1;
            }
            if let Some(step) = record["step_index"].as_u64() {
                seen_steps.insert(step);
            }
            emitter.record(&mut session, line, record, emit)?;
            Ok(true)
        };
        let is_recent = recent(&metadata, self.bound.now_ms);
        let mut state = Scan::new(is_recent, options.emit_torn).resumed(
            offset,
            options.start_line,
            options.start_malformed,
        );
        let mut reader = BufReader::new(&file);
        reader
            .seek(SeekFrom::Start(offset))
            .map_err(|e| io(path, e))?;
        scan(&mut reader, path, &mut state, observer, &mut visit)?;

        let index = emitter.index;
        let (boundary_session, boundary_entries) =
            boundary.unwrap_or_else(|| (session.clone(), index));
        let malformed = state.reported_malformed();
        if malformed > 0 {
            diagnostics.push(malformed_records(
                path,
                &format!("{malformed} nonempty records were not valid JSON objects"),
            ));
        }
        if clipped > 0 {
            diagnostics.push(unsupported_transcript(
                path,
                &format!("{clipped} Antigravity transcript records have clipped content"),
            ));
        }
        if let Some(expected) = expected_steps
            && expected != seen_steps.len() as u64
        {
            diagnostics.push(unsupported_transcript(
                path,
                &format!(
                    "Antigravity transcript covers {} of {expected} recorded steps",
                    seen_steps.len()
                ),
            ));
        }
        Ok(ParsedSession {
            session,
            complete: diagnostics.is_empty(),
            diagnostics,
            recheck: state.recheck || metadata_recheck,
            consumed: Some(state.consumed),
            lines: Some(state.lines),
            entries: index,
            malformed: state.malformed,
            torn: state.torn,
            boundary_session: Some(boundary_session),
            boundary_entries: Some(boundary_entries),
            file_identity: Some(identity),
            companions: Some(companions),
            content_hash: None,
        })
    }
}

fn discover_archived(
    policy: &Policy,
    archive: &Path,
    chosen: &mut BTreeMap<String, Candidate>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<()> {
    let mut archived_files = Vec::new();
    let failed = match fs::symlink_metadata(archive.components().as_path()) {
        Ok(meta) if meta.is_dir() => walk_archive(policy, archive, &mut archived_files).is_err(),
        Ok(_) => true,
        Err(err) => err.kind() != std::io::ErrorKind::NotFound,
    };
    if failed {
        diagnostics.push(unavailable(archive, "Archive could not be enumerated"));
    }
    policy.guard.refresh_paths();
    for path in archived_files {
        let id = session_id_from_path(&path);
        if policy.skip_file(&path) || policy.omit(&id, None, diagnostics)? {
            continue;
        }
        if !policy.lenient() && (!valid_id(&id) || path.to_str().is_none()) {
            if path.starts_with(archive.join("antigravity"))
                || matches!(
                    archive_kind(&path),
                    Ok(ArchiveKind::Agent(Agent::Antigravity))
                )
            {
                diagnostics.push(unavailable(
                    &path,
                    "Antigravity archive name is not a valid session id",
                ));
            }
            continue;
        }
        let source = path.to_string_lossy().into_owned();
        let dependencies = vec![path.clone()];
        let Ok(fp) = fingerprint(&dependencies) else {
            diagnostics.push(unavailable(&path, SESSION_METADATA));
            continue;
        };
        let cached = policy
            .lookup
            .and_then(|l| l.known(&source))
            .filter(|k| k.key.agent == Agent::Antigravity && k.key.id == id && k.fingerprint == fp);
        if cached.is_none() {
            match archive_kind(&path) {
                Ok(ArchiveKind::Agent(Agent::Antigravity)) => {}
                Ok(_) => continue,
                Err(_) => {
                    diagnostics.push(unavailable(&path, "Archive transcript could not be read"));
                    continue;
                }
            }
        }
        let Ok(modified) = modified_ns(&path) else {
            diagnostics.push(unavailable(&path, SESSION_METADATA));
            continue;
        };

        let candidate = Candidate {
            live: false,
            modified,
            raw: RawSession {
                key: SessionKey {
                    agent: Agent::Antigravity,
                    id: id.clone(),
                },
                source,
                dependencies,
                fingerprint: fp,
                snapshot: None,
            },
        };
        if chosen.get(&id).is_none_or(|old| candidate.beats(old)) {
            chosen.insert(id, candidate);
        }
    }
    Ok(())
}

impl Source for Antigravity {
    fn agent(&self) -> Agent {
        Agent::Antigravity
    }

    fn discover_with(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
    ) -> Result<Discovery> {
        Ok(self
            .inventory(ctx, lookup, None)?
            .into_discovery(self.agent()))
    }

    fn inventory(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
        key: Option<&SessionKey>,
    ) -> Result<Inventory> {
        let mut policy = Policy::new(self, ctx, key, lookup)?;
        let discovery = policy.discover()?;
        let (matches, links) = policy.into_results();
        if let Some(lookup) = lookup {
            for links in links {
                lookup.save_links(links);
            }
        }
        Ok(Inventory { discovery, matches })
    }

    fn parse(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        let policy = Policy::new(self, &self.bound, None, None)?;
        let mut deps = policy.checked(raw)?;
        policy.check_options(options)?;
        if self.bound.indexing {
            if options.guard.is_some() {
                return Err(Error::ResumeRejected);
            }
            sqlite::require_full_read(self.agent(), options)?;
        }
        let mut before = policy.prepare_read(raw, &mut deps, true)?;
        if let Some(diagnostic) = deps.lineage_failure.take() {
            return Ok(self.unreadable(
                raw,
                &deps,
                &raw.key.id,
                NativeFailure {
                    diagnostic,
                    transient: true,
                },
            ));
        }
        let (parsed, native_snapshot) = self.parse_impl(
            ParseGuard {
                policy: &policy,
                before: before.as_mut(),
            },
            deps,
            raw,
            options,
            observer,
            emit,
        )?;
        policy.finish(raw, parsed, before, native_snapshot)
    }

    fn transcript<'a>(&self, raw: &'a RawSession) -> Option<&'a Path> {
        let policy = Policy::new(self, &self.bound, None, None).ok()?;
        let mut deps = policy.checked(raw).ok()?;
        let path = deps.transcript.as_deref()?;
        let found = raw
            .dependencies
            .iter()
            .map(PathBuf::as_path)
            .find(|p| *p == path)?;
        if !self.bound.indexing && !matches!(native_state(&deps), Native::Absent) {
            return None;
        }
        policy.check_lineage(raw, &mut deps, false).ok()?;
        if deps.lineage_failure.is_some() {
            return None;
        }
        Some(found)
    }

    fn drifted(&self, raw: &RawSession) -> bool {
        let Ok(policy) = Policy::new(self, &self.bound, None, None) else {
            return true;
        };
        let Ok(mut deps) = policy.checked(raw) else {
            return true;
        };
        if !policy.lenient() {
            return policy.prepare_read(raw, &mut deps, false).is_err()
                || deps.lineage_failure.is_some();
        }
        fingerprint(&raw.dependencies).map_or(true, |current| current != raw.fingerprint)
    }
}

pub(crate) fn parse_file_from_offset(
    ctx: Option<&DiscoveryContext>,
    path: &Path,
    options: &ParseOptions,
    now_ms: Timestamp,
    observer: Option<&mut dyn ParseObserver>,
    emit: &mut dyn FnMut(Entry) -> Result<()>,
) -> Result<ParsedSession> {
    if compressed(path) {
        return Err(Error::InvalidArgument(
            "compressed transcripts cannot be read from a byte offset".into(),
        ));
    }
    let standalone;
    let ctx = if let Some(ctx) = ctx {
        ctx
    } else {
        standalone = DiscoveryContext::new(
            crate::resolve_roots(Path::new(""), &BTreeMap::new())?,
            now_ms,
        );
        &standalone
    };
    let reader = Antigravity::new(ctx);
    let policy = Policy::new(&reader, ctx, None, None)?;
    let id = session_id_from_path(path);
    policy.check_options(options)?;
    if policy.skip_file(path) {
        return Err(policy.guard.excluded());
    }
    if ctx.indexing || !ctx.exclusions().is_empty() {
        policy.check_offset(path, &id)?;
    }

    let raw = RawSession {
        key: SessionKey {
            agent: Agent::Antigravity,
            id,
        },
        source: path.to_string_lossy().into_owned(),
        dependencies: vec![path.to_path_buf()],
        fingerprint: Fingerprint {
            signature: String::new(),
            title_mark: None,
        },
        snapshot: None,
    };
    let mut deps = Dependencies::standalone(path);
    policy.check_lineage(&raw, &mut deps, false)?;
    if let Some(failure) = deps.lineage_failure {
        return Err(Error::InvalidArgument(failure.message));
    }
    reader
        .parse_impl(
            ParseGuard {
                policy: &policy,
                before: None,
            },
            deps,
            &raw,
            options,
            observer,
            emit,
        )
        .map(|(parsed, _)| parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::ConversationLinks;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn summary_snapshot_failure_lasts_only_for_the_current_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap(),
            0,
        )
        .with_indexing();
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root).unwrap();
        let database = root.join("conversation_summaries.db");
        rusqlite::Connection::open(&database)
            .unwrap()
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT);
                 INSERT INTO conversation_summaries VALUES ('child');",
            )
            .unwrap();
        let staging = dir.path().join("staging");
        let reader = Antigravity::with_staging(&ctx, &staging);
        let mut policy = Policy::new(&reader, &ctx, None, None).unwrap();
        let first = policy.discover().unwrap();
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        let (_, diagnostic) = read_summary(&policy, &database, None, Some(&staging), "child");
        assert_eq!(diagnostic.as_ref(), Some(&first.diagnostics[0]));
        let next = reader.discover(&ctx).unwrap();
        assert_eq!(next.sessions[0].key.id, "child");
    }

    #[test]
    fn an_index_change_during_native_preflight_stops_emission() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap(),
            0,
        )
        .with_indexing()
        .with_exclusions(
            crate::Exclusions::new(
                BTreeSet::from([SessionKey {
                    agent: Agent::Antigravity,
                    id: "top".into(),
                }]),
                [],
            )
            .unwrap(),
        );
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root.join("conversations")).unwrap();
        let index = rusqlite::Connection::open(root.join("conversation_summaries.db")).unwrap();
        index
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);
                 INSERT INTO conversation_summaries VALUES ('child',NULL);",
            )
            .unwrap();
        let native = rusqlite::Connection::open(native_database(root, "child")).unwrap();
        native.execute_batch(
            "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
             INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
        ).unwrap();
        let found = Antigravity::new(&ctx).discover(&ctx).unwrap();
        let raw = &found.sessions[0];
        let reader = Antigravity::new(&ctx);
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                index
                    .execute(
                        "UPDATE conversation_summaries SET parent_conversation_id='top'",
                        [],
                    )
                    .unwrap();
            })));
        })));
        let result = reader.parse(raw, &ParseOptions::default(), None, &mut |_| {
            panic!("emitted after the index changed")
        });
        assert!(matches!(result, Err(Error::InvalidArgument(_))));
        assert!(reader.discover(&ctx).unwrap().sessions.is_empty());
    }

    #[test]
    fn a_live_summary_update_during_discovery_succeeds_unless_a_listed_parent_appears() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap(),
            0,
        )
        .with_indexing()
        .with_exclusions(
            crate::Exclusions::new(
                BTreeSet::from([SessionKey {
                    agent: Agent::Antigravity,
                    id: "top".into(),
                }]),
                [],
            )
            .unwrap(),
        );
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root.join("conversations")).unwrap();
        let index = rusqlite::Connection::open(root.join("conversation_summaries.db")).unwrap();
        index
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT, step_count INTEGER, parent_conversation_id TEXT);
                 INSERT INTO conversation_summaries VALUES ('child', 1, NULL);",
            )
            .unwrap();
        let native = rusqlite::Connection::open(native_database(root, "child")).unwrap();
        native
            .execute_batch(
                "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
                 INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let index_path = root.join("conversation_summaries.db");
        let update_count = index_path.clone();
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                rusqlite::Connection::open(&update_count)
                    .unwrap()
                    .execute(
                        "UPDATE conversation_summaries SET step_count=2 WHERE conversation_id='child'",
                        [],
                    )
                    .unwrap();
            })));
        })));
        let found = reader.discover(&ctx).unwrap();
        assert_eq!(found.sessions.len(), 1);
        assert_eq!(found.sessions[0].key.id, "child");

        let reader = Antigravity::new(&ctx);
        let add_parent = index_path;
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                rusqlite::Connection::open(&add_parent)
                    .unwrap()
                    .execute(
                        "UPDATE conversation_summaries SET parent_conversation_id='top' WHERE conversation_id='child'",
                        [],
                    )
                    .unwrap();
            })));
        })));
        assert!(reader.discover(&ctx).is_err());
        assert!(sqlite::BEFORE_COPY.take().is_none());
        assert!(reader.discover(&ctx).unwrap().sessions.is_empty());
    }

    #[derive(Default)]
    struct Links(std::cell::RefCell<Vec<ConversationLinks>>);

    impl DiscoveryLookup for Links {
        fn known(&self, _: &str) -> Option<crate::sources::KnownSource> {
            None
        }
        fn known_links(&self, database: &Path) -> Option<ConversationLinks> {
            let links = self.0.borrow();
            links.iter().find(|l| l.database == database).cloned()
        }
        fn wants_links(&self) -> bool {
            true
        }
        fn save_links(&self, links: ConversationLinks) {
            self.0.borrow_mut().push(links);
        }
    }

    impl Links {
        fn ids(&self) -> Vec<String> {
            let links = self.0.borrow();
            links.iter().map(|links| links.key.id.clone()).collect()
        }
    }

    fn settle(database: &Path) {
        let file = fs::File::options().write(true).open(database).unwrap();
        file.set_modified(std::time::UNIX_EPOCH).unwrap();
    }

    fn unrelated_conversations(dir: &Path) -> DiscoveryContext {
        let top = SessionKey {
            agent: Agent::Antigravity,
            id: "top".into(),
        };
        let ctx = DiscoveryContext::new(crate::resolve_roots(dir, &BTreeMap::new()).unwrap(), 0)
            .with_exclusions(crate::Exclusions::new([top].into(), []).unwrap());
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root.join("conversations")).unwrap();
        for id in ["before", "child"] {
            let database = native_database(root, id);
            rusqlite::Connection::open(&database)
                .unwrap()
                .execute_batch("CREATE TABLE steps(idx INTEGER);")
                .unwrap();
            settle(&database);
        }
        ctx
    }

    #[test]
    fn stored_links_spare_the_copy_of_a_database() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = unrelated_conversations(dir.path());
        let links = Links::default();
        let discover = || Antigravity::new(&ctx).discover_with(&ctx, Some(&links));
        discover().unwrap();
        assert_eq!(links.ids(), ["before", "child"]);
        sqlite::BEFORE_COPY.set(Some(Box::new(|| ())));
        assert_eq!(discover().unwrap().sessions.len(), 2);
        assert!(sqlite::BEFORE_COPY.take().is_some());
    }

    /// Discovers while the summaries gain `parent` as the parent of `child`.
    fn discover_during_a_change(parent: &'static str, links: &Links) -> Result<Discovery> {
        let dir = tempfile::tempdir().unwrap();
        let ctx = unrelated_conversations(dir.path());
        let index = ctx.roots.antigravity_data.join("conversation_summaries.db");
        let index = rusqlite::Connection::open(index).unwrap();
        index
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);",
            )
            .unwrap();
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                index
                    .execute(
                        "INSERT INTO conversation_summaries VALUES ('child', ?1)",
                        [parent],
                    )
                    .unwrap();
            })));
        })));
        let found = Antigravity::new(&ctx).discover_with(&ctx, Some(links));
        assert!(sqlite::BEFORE_COPY.take().is_none());
        found
    }

    #[test]
    fn links_are_saved_after_a_harmless_change_during_discovery() {
        let links = Links::default();
        discover_during_a_change("free", &links).unwrap();
        assert_eq!(links.ids(), ["before", "child"]);
    }

    #[test]
    fn a_discovery_that_fails_saves_no_links() {
        let links = Links::default();
        assert!(discover_during_a_change("top", &links).is_err());
        assert_eq!(links.ids(), [] as [&str; 0]);
    }

    #[test]
    fn a_reader_remembers_a_root_it_read_to_check_what_may_be_saved() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = unrelated_conversations(dir.path());
        let root = &ctx.roots.antigravity_data;
        for (id, links) in [
            ("before", b"\x32\x03top" as &[u8]),
            ("child", b"\x2a\x06before"),
        ] {
            let native = rusqlite::Connection::open(native_database(root, id)).unwrap();
            native
                .execute_batch("CREATE TABLE trajectory_metadata_blob(id TEXT, data BLOB);")
                .unwrap();
            native
                .execute(
                    "INSERT INTO trajectory_metadata_blob VALUES('main', ?1)",
                    [links],
                )
                .unwrap();
            drop(native);
            settle(&native_database(root, id));
        }
        let reader = Antigravity::new(&ctx);
        let links = Links::default();
        let child = SessionKey {
            agent: Agent::Antigravity,
            id: "child".into(),
        };
        let look_up = || reader.inventory(&ctx, Some(&links), Some(&child)).unwrap();
        assert_eq!(look_up().discovery.sessions.len(), 1);
        assert_eq!(links.ids(), [] as [&str; 0]);
        sqlite::BEFORE_COPY.set(Some(Box::new(|| ())));
        look_up();
        assert!(sqlite::BEFORE_COPY.take().is_some());
    }

    #[test]
    fn discover_archived_rechecks_current_summaries_after_live_shared_update() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("archive");
        fs::create_dir_all(&archive).unwrap();
        let mut roots = crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        roots.archive = Some(archive.clone());
        let ctx = DiscoveryContext::new(roots, 0)
            .with_indexing()
            .with_exclusions(
                crate::Exclusions::new(
                    BTreeSet::from([SessionKey {
                        agent: Agent::Antigravity,
                        id: "top".into(),
                    }]),
                    [],
                )
                .unwrap(),
            );
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root.join("conversations")).unwrap();
        let summaries = root.join("conversation_summaries.db");
        rusqlite::Connection::open(&summaries)
            .unwrap()
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT, step_count INTEGER, parent_conversation_id TEXT);
                 INSERT INTO conversation_summaries VALUES ('live', 1, NULL);",
            )
            .unwrap();
        rusqlite::Connection::open(native_database(root, "live"))
            .unwrap()
            .execute_batch(
                "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
                 INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
            )
            .unwrap();
        fs::write(
            archive.join("arch.jsonl"),
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"content\":\"archived prompt\"}\n",
        )
        .unwrap();
        let reader = Antigravity::new(&ctx);
        let link_arch = summaries;
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                rusqlite::Connection::open(&link_arch)
                    .unwrap()
                    .execute(
                        "INSERT INTO conversation_summaries VALUES ('arch', 1, 'top')",
                        [],
                    )
                    .unwrap();
            })));
        })));
        let found = reader.discover(&ctx).unwrap();
        assert!(sqlite::BEFORE_COPY.take().is_none());
        let ids: Vec<_> = found.sessions.iter().map(|s| s.key.id.as_str()).collect();
        assert_eq!(ids, ["live"]);
    }

    #[test]
    fn a_parent_link_to_a_listed_session_appearing_during_parse_emits_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap(),
            0,
        )
        .with_indexing()
        .with_exclusions(
            crate::Exclusions::new(
                BTreeSet::from([SessionKey {
                    agent: Agent::Antigravity,
                    id: "top".into(),
                }]),
                [],
            )
            .unwrap(),
        );
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root.join("conversations")).unwrap();
        let index = rusqlite::Connection::open(root.join("conversation_summaries.db")).unwrap();
        index
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);
                 INSERT INTO conversation_summaries VALUES ('child', NULL);",
            )
            .unwrap();
        let native = rusqlite::Connection::open(native_database(root, "child")).unwrap();
        native
            .execute_batch(
                "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
                 CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB);
                 INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let found = reader.discover(&ctx).unwrap();
        let raw = &found.sessions[0];
        let native_path = native_database(root, "child");
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            rusqlite::Connection::open(&native_path)
                .unwrap()
                .execute(
                    "INSERT OR REPLACE INTO trajectory_metadata_blob VALUES('main', X'3203746f70')",
                    [],
                )
                .unwrap();
        })));
        let result = reader.parse(raw, &ParseOptions::default(), None, &mut |_| {
            panic!("emitted after listed parent link appeared")
        });
        assert!(matches!(
            result,
            Err(Error::Excluded(_) | Error::InvalidArgument(_))
        ));
        assert!(reader.discover(&ctx).unwrap().sessions.is_empty());
    }

    #[test]
    fn a_directory_swapped_for_a_link_into_a_listed_path_during_parse_emits_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let held = dir.path().join("held");
        fs::create_dir_all(&store).unwrap();
        fs::create_dir_all(&held).unwrap();
        let ctx = DiscoveryContext::new(crate::resolve_roots(&store, &BTreeMap::new()).unwrap(), 0)
            .with_indexing()
            .with_exclusions(crate::Exclusions::new(BTreeSet::new(), [held.clone()]).unwrap());
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root.join("conversations")).unwrap();
        let logs = export_logs(root, "child");
        fs::create_dir_all(&logs).unwrap();
        fs::write(
            logs.join("transcript_full.jsonl"),
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"content\":\"prompt\"}\n",
        )
        .unwrap();
        let index = rusqlite::Connection::open(root.join("conversation_summaries.db")).unwrap();
        index
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);
                 INSERT INTO conversation_summaries VALUES ('child', NULL);",
            )
            .unwrap();
        let native = rusqlite::Connection::open(native_database(root, "child")).unwrap();
        native
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
                 INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let found = reader.discover(&ctx).unwrap();
        let raw = &found.sessions[0];

        let brain_child = root.join("brain/child");
        let moved_brain = held.join("child");
        let hook_brain = brain_child.clone();
        let hook_moved = moved_brain.clone();
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            fs::rename(&hook_brain, &hook_moved).unwrap();
            symlink(&hook_moved, &hook_brain).unwrap();
        })));
        let result = reader.parse(raw, &ParseOptions::default(), None, &mut |_| {
            panic!("emitted after directory swap into listed path")
        });
        assert!(sqlite::BEFORE_COPY.take().is_none());
        assert!(matches!(result, Err(Error::Excluded(_))), "{result:?}");
        fs::remove_file(&brain_child).unwrap();
        fs::rename(&moved_brain, &brain_child).unwrap();

        let found = reader.discover(&ctx).unwrap();
        let raw = &found.sessions[0];
        let moved_store = held.join("store");
        let hook_native = native_database(root, "child");
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            rusqlite::Connection::open(&hook_native)
                .unwrap()
                .execute("INSERT INTO steps VALUES(1,21,2,NULL,NULL,NULL,0)", [])
                .unwrap();
            fs::rename(&store, &moved_store).unwrap();
            symlink(&moved_store, &store).unwrap();
        })));
        let result = reader.parse(raw, &ParseOptions::default(), None, &mut |_| {
            panic!("emitted after store swap into listed path")
        });
        assert!(sqlite::BEFORE_COPY.take().is_none());
        assert!(matches!(result, Err(Error::Excluded(_))), "{result:?}");
    }

    #[test]
    fn native_snapshot_exclusion_after_preflight_stops_export_emission() {
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private");
        fs::write(&private, "").unwrap();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap(),
            0,
        )
        .with_exclusions(crate::Exclusions::new(BTreeSet::new(), [private.clone()]).unwrap());
        let root = &ctx.roots.antigravity_data;
        let logs = export_logs(root, "child");
        fs::create_dir_all(&logs).unwrap();
        fs::write(
            logs.join("transcript.jsonl"),
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"content\":\"prompt\"}\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("conversations")).unwrap();
        fs::write(native_database(root, "child"), "invalid SQLite").unwrap();
        let reader = Antigravity::new(&ctx);
        let found = reader.discover(&ctx).unwrap();
        let raw = &found.sessions[0];
        let policy = Policy::new(&reader, &ctx, None, None).unwrap();
        let deps = policy.checked(raw).unwrap();
        symlink(private, root.join("conversations/child.db-wal")).unwrap();
        let result = reader.parse_impl(
            ParseGuard {
                policy: &policy,
                before: None,
            },
            deps,
            raw,
            &ParseOptions::default(),
            None,
            &mut |_| panic!("export emitted after native exclusion"),
        );
        assert!(matches!(result, Err(Error::Excluded(_))));
    }

    #[test]
    fn transient_sqlite_copy_churn_during_lineage_or_summary_read_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap(),
            0,
        )
        .with_indexing()
        .with_exclusions(
            crate::Exclusions::new(
                BTreeSet::from([SessionKey {
                    agent: Agent::Antigravity,
                    id: "top".into(),
                }]),
                [],
            )
            .unwrap(),
        );
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root.join("conversations")).unwrap();
        let summaries = root.join("conversation_summaries.db");
        rusqlite::Connection::open(&summaries)
            .unwrap()
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT, step_count INTEGER);
                 INSERT INTO conversation_summaries VALUES ('child', 1);",
            )
            .unwrap();
        let native_path = native_database(root, "child");
        rusqlite::Connection::open(&native_path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
                 INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);

        let churn_summaries = summaries.clone();
        let churn_summaries_again = summaries;
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            rusqlite::Connection::open(&churn_summaries)
                .unwrap()
                .execute(
                    "UPDATE conversation_summaries SET step_count=2 WHERE conversation_id='child'",
                    [],
                )
                .unwrap();
            sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                rusqlite::Connection::open(&churn_summaries_again)
                    .unwrap()
                    .execute(
                        "UPDATE conversation_summaries SET step_count=3 WHERE conversation_id='child'",
                        [],
                    )
                    .unwrap();
            })));
        })));
        let key = SessionKey {
            agent: Agent::Antigravity,
            id: "child".into(),
        };
        assert!(matches!(
            reader.inventory(&ctx, None, Some(&key)),
            Err(Error::InvalidArgument(_))
        ));
        assert!(sqlite::BEFORE_COPY.take().is_none());

        let found = reader.inventory(&ctx, None, Some(&key)).unwrap();
        let raw = &found.discovery.sessions[0];
        let churn_native = native_path.clone();
        let churn_native_again = native_path;
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                rusqlite::Connection::open(&churn_native)
                    .unwrap()
                    .execute("INSERT INTO steps VALUES(1,21,2,NULL,NULL,NULL,0)", [])
                    .unwrap();
                sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                    rusqlite::Connection::open(&churn_native_again)
                        .unwrap()
                        .execute("INSERT INTO steps VALUES(2,21,2,NULL,NULL,NULL,0)", [])
                        .unwrap();
                })));
            })));
        })));
        let result = reader.parse(raw, &ParseOptions::default(), None, &mut |_| {
            panic!("emitted on transient sqlite churn")
        });
        assert!(sqlite::BEFORE_COPY.take().is_none());
        assert!(matches!(result, Err(Error::InvalidArgument(_))));
    }

    #[test]
    fn open_native_transient_sqlite_churn_without_exclusions_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap(),
            0,
        )
        .with_indexing();
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root.join("conversations")).unwrap();
        rusqlite::Connection::open(root.join("conversation_summaries.db"))
            .unwrap()
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT, step_count INTEGER);
                 INSERT INTO conversation_summaries VALUES ('child', 1);",
            )
            .unwrap();
        let native_path = native_database(root, "child");
        rusqlite::Connection::open(&native_path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
                 INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let key = SessionKey {
            agent: Agent::Antigravity,
            id: "child".into(),
        };
        let found = reader.inventory(&ctx, None, Some(&key)).unwrap();
        let raw = &found.discovery.sessions[0];
        let churn_open = native_path.clone();
        let churn_open_again = native_path;
        sqlite::BEFORE_COPY.set(Some(Box::new(move || {
            sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                rusqlite::Connection::open(&churn_open)
                    .unwrap()
                    .execute("INSERT INTO steps VALUES(1,21,2,NULL,NULL,NULL,0)", [])
                    .unwrap();
                sqlite::BEFORE_COPY.set(Some(Box::new(move || {
                    rusqlite::Connection::open(&churn_open_again)
                        .unwrap()
                        .execute("INSERT INTO steps VALUES(2,21,2,NULL,NULL,NULL,0)", [])
                        .unwrap();
                })));
            })));
        })));
        let result = reader.parse(raw, &ParseOptions::default(), None, &mut |_| {
            panic!("emitted on open_native transient churn")
        });
        assert!(sqlite::BEFORE_COPY.take().is_none());
        assert!(matches!(result, Err(Error::InvalidArgument(_))));
    }

    #[test]
    fn compressed_offset_read_is_rejected_at_offset_zero() {
        let err = parse_file_from_offset(
            None,
            Path::new("/tmp/session.jsonl.zst"),
            &ParseOptions::default(),
            0,
            None,
            &mut |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));
    }

    fn setup_fts_store(dir: &Path, ids: &[&str]) -> (DiscoveryContext, rusqlite::Connection) {
        let ctx = DiscoveryContext::new(crate::resolve_roots(dir, &BTreeMap::new()).unwrap(), 0)
            .with_indexing()
            .with_exclusions(
                crate::Exclusions::new(
                    BTreeSet::from([SessionKey {
                        agent: Agent::Antigravity,
                        id: "top".into(),
                    }]),
                    [],
                )
                .unwrap(),
            );
        let root = &ctx.roots.antigravity_data;
        fs::create_dir_all(root.join("conversations")).unwrap();
        let index = rusqlite::Connection::open(root.join("conversation_summaries.db")).unwrap();
        index
            .execute_batch(
                "CREATE TABLE conversation_summaries(
                     conversation_id TEXT,
                     title TEXT,
                     workspace_uris TEXT,
                     parent_conversation_id TEXT,
                     step_count INTEGER
                 );
                 CREATE TABLE conversation_parents(
                     conversation_id TEXT,
                     parent_id TEXT
                 );
                 CREATE VIRTUAL TABLE conversations_fts USING fts5(
                     conversation_id,
                     chunk_index,
                     title,
                     archived,
                     workspace
                 );",
            )
            .unwrap();
        for id in ids {
            let native = rusqlite::Connection::open(native_database(root, id)).unwrap();
            native
                .execute_batch(
                    "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
                     INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
                )
                .unwrap();
        }
        (ctx, index)
    }

    #[test]
    fn indexed_parent_queries_links_without_scanning_conversations_fts() {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, index) = setup_fts_store(dir.path(), &[]);
        index
            .execute_batch(
                "INSERT INTO conversation_summaries VALUES ('primary', NULL, NULL, 'top', 1);
                 INSERT INTO conversation_summaries VALUES ('secondary', NULL, NULL, NULL, 1);
                 INSERT INTO conversation_parents VALUES ('secondary', 'parent-from-table');
                 INSERT INTO conversation_summaries VALUES ('plain', NULL, NULL, NULL, 1);
                 INSERT INTO conversation_summaries VALUES ('dup', NULL, NULL, NULL, 1);
                 INSERT INTO conversation_summaries VALUES ('dup', NULL, NULL, 'top', 1);
                 INSERT INTO conversation_summaries VALUES ('blob-dup', NULL, NULL, 'top', 1);
                 INSERT INTO conversation_summaries VALUES ('blob-dup', NULL, NULL, CAST('blob-dup' AS BLOB), 1);
                 INSERT INTO conversation_parents VALUES ('primary', 'ignored-secondary');
                 INSERT INTO conversation_summaries VALUES ('bad', NULL, NULL, X'0102', 1);
                 INSERT INTO conversations_fts VALUES ('plain', -1, 'FTS', 1, 'file:///ws');",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let policy = Policy::new(&reader, &ctx, None, None).unwrap();
        let db = ctx.roots.antigravity_data.join("conversation_summaries.db");
        let (snap, _) = snapshot_summaries(&policy, &db, None)
            .ok()
            .unwrap()
            .unwrap();

        metadata::FTS_SCANS.set(0);
        assert_eq!(
            metadata::indexed_parent(&policy, &db, Some(&snap), "primary")
                .unwrap()
                .as_deref(),
            Some("top")
        );
        assert_eq!(
            metadata::indexed_parent(&policy, &db, Some(&snap), "secondary")
                .unwrap()
                .as_deref(),
            Some("parent-from-table")
        );
        assert_eq!(
            metadata::indexed_parent(&policy, &db, Some(&snap), "plain").unwrap(),
            None
        );
        assert_eq!(
            metadata::indexed_parent(&policy, &db, Some(&snap), "dup")
                .unwrap()
                .as_deref(),
            Some("top")
        );
        assert!(metadata::indexed_parent(&policy, &db, Some(&snap), "blob-dup").is_err());
        assert!(metadata::indexed_parent(&policy, &db, Some(&snap), "bad").is_err());
        assert_eq!(metadata::FTS_SCANS.get(), 0);
    }

    #[test]
    fn transcript_skips_lineage_and_fts_for_native_only_and_checks_exports() {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, index) = setup_fts_store(dir.path(), &["native-only", "dual"]);
        let root = &ctx.roots.antigravity_data;
        let exp_logs = export_logs(root, "export-only");
        fs::create_dir_all(&exp_logs).unwrap();
        fs::write(
            exp_logs.join("transcript.jsonl"),
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"content\":\"hi\"}\n",
        )
        .unwrap();
        let dual_logs = export_logs(root, "dual");
        fs::create_dir_all(&dual_logs).unwrap();
        fs::write(
            dual_logs.join("transcript.jsonl"),
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"content\":\"hi\"}\n",
        )
        .unwrap();
        let sub_logs = export_logs(root, "hidden-export");
        fs::create_dir_all(&sub_logs).unwrap();
        fs::write(
            sub_logs.join("transcript.jsonl"),
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"content\":\"hi\"}\n",
        )
        .unwrap();
        index
            .execute_batch(
                "INSERT INTO conversation_summaries VALUES ('native-only', 'N', 'file:///n', NULL, 1);
                 INSERT INTO conversation_summaries VALUES ('dual', 'D', 'file:///d', NULL, 1);
                 INSERT INTO conversation_summaries VALUES ('export-only', 'E', 'file:///e', NULL, 1);
                 INSERT INTO conversation_summaries VALUES ('hidden-export', 'H', 'file:///h', NULL, 1);
                 INSERT INTO conversations_fts VALUES ('native-only', -1, 'N', 0, 'file:///n');",
            )
            .unwrap();
        let found = Antigravity::new(&ctx).discover(&ctx).unwrap();
        let raw_native = found
            .sessions
            .iter()
            .find(|s| s.key.id == "native-only")
            .unwrap();
        let raw_export = found
            .sessions
            .iter()
            .find(|s| s.key.id == "export-only")
            .unwrap();
        let raw_hidden = found
            .sessions
            .iter()
            .find(|s| s.key.id == "hidden-export")
            .unwrap();

        let fresh_reader = Antigravity::new(&ctx);
        metadata::FTS_SCANS.set(0);
        sqlite::BEFORE_COPY.set(Some(Box::new(|| {
            panic!("native-only transcript() must not snapshot databases")
        })));
        assert_eq!(fresh_reader.transcript(raw_native), None);
        assert!(sqlite::BEFORE_COPY.take().is_some());
        assert_eq!(metadata::FTS_SCANS.get(), 0);

        let non_indexing_ctx =
            DiscoveryContext::new(ctx.roots.clone(), 0).with_exclusions(ctx.exclusions().clone());
        let non_indexing = Antigravity::new(&non_indexing_ctx);
        let non_found = non_indexing.discover(&non_indexing_ctx).unwrap();
        let non_raw_dual = non_found
            .sessions
            .iter()
            .find(|s| s.key.id == "dual")
            .unwrap();
        sqlite::BEFORE_COPY.set(Some(Box::new(|| {
            panic!("non-indexing dual transcript() must not snapshot databases")
        })));
        assert_eq!(non_indexing.transcript(non_raw_dual), None);
        assert!(sqlite::BEFORE_COPY.take().is_some());
        assert_eq!(metadata::FTS_SCANS.get(), 0);

        assert_eq!(
            fresh_reader.transcript(raw_export),
            Some(exp_logs.join("transcript.jsonl").as_path())
        );
        assert_eq!(metadata::FTS_SCANS.get(), 0);

        index
            .execute(
                "UPDATE conversation_summaries SET parent_conversation_id='top' WHERE conversation_id='hidden-export'",
                [],
            )
            .unwrap();
        assert_eq!(fresh_reader.transcript(raw_hidden), None);
        assert_eq!(metadata::FTS_SCANS.get(), 0);
    }

    #[test]
    fn strict_parse_scans_fts_once_after_summaries_change_and_preserves_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, index) = setup_fts_store(dir.path(), &["s1", "s2", "s3", "dup"]);
        index
            .execute_batch(
                "INSERT INTO conversation_summaries VALUES ('s1', NULL, NULL, NULL, 0);
                 INSERT INTO conversation_summaries VALUES ('s2', NULL, NULL, NULL, 1);
                 INSERT INTO conversation_summaries VALUES ('s3', NULL, NULL, NULL, 1);
                 INSERT INTO conversation_summaries VALUES ('dup', NULL, NULL, NULL, 1);
                 INSERT INTO conversations_fts VALUES ('s1', -1, 'Title 1', 1, 'file:///ws1');
                 INSERT INTO conversations_fts VALUES ('s2', -1, 'Title 2', 0, 'file:///ws2');
                 INSERT INTO conversations_fts VALUES ('s3', -1, 'Title 3', 1, 'file:///ws3');
                 INSERT INTO conversations_fts VALUES ('dup', -1, 'A', 0, 'file:///a');
                 INSERT INTO conversations_fts VALUES ('dup', -1, 'B', 1, 'file:///b');",
            )
            .unwrap();
        let history = ctx.roots.antigravity_data.join("history.jsonl");
        fs::write(&history, "").unwrap();
        let reader = Antigravity::new(&ctx);
        metadata::FTS_SCANS.set(0);
        let found = reader.discover(&ctx).unwrap();
        assert_eq!(metadata::FTS_SCANS.get(), 1);
        metadata::FTS_SCANS.set(0);
        let _ = reader.discover(&ctx).unwrap();
        assert_eq!(metadata::FTS_SCANS.get(), 0);
        let by_id = |id: &str| found.sessions.iter().find(|s| s.key.id == id).unwrap();
        fs::write(&history, "{}\n").unwrap();
        metadata::FTS_SCANS.set(0);
        let _ = reader.discover(&ctx).unwrap();
        assert_eq!(metadata::FTS_SCANS.get(), 0);
        let parsed_s1 = reader
            .parse(by_id("s1"), &ParseOptions::default(), None, &mut |_| Ok(()))
            .unwrap();
        assert_eq!(metadata::FTS_SCANS.get(), 0);
        assert_eq!(parsed_s1.session.title.as_deref(), Some("Title 1"));
        assert!(parsed_s1.session.archived);
        assert_eq!(parsed_s1.session.cwd.as_deref(), Some(Path::new("/ws1")));

        index
            .execute(
                "UPDATE conversation_summaries SET step_count=1 WHERE conversation_id='s1'",
                [],
            )
            .unwrap();
        metadata::FTS_SCANS.set(0);
        let p1 = reader
            .parse(by_id("s1"), &ParseOptions::default(), None, &mut |_| Ok(()))
            .unwrap();
        let p2 = reader
            .parse(by_id("s2"), &ParseOptions::default(), None, &mut |_| Ok(()))
            .unwrap();
        let p3 = reader
            .parse(by_id("s3"), &ParseOptions::default(), None, &mut |_| Ok(()))
            .unwrap();
        let pdup = reader
            .parse(
                by_id("dup"),
                &ParseOptions::default(),
                None,
                &mut |_| Ok(()),
            )
            .unwrap();
        assert_eq!(metadata::FTS_SCANS.get(), 1);
        assert_eq!(p1.session.title.as_deref(), Some("Title 1"));
        assert!(p1.session.archived);
        assert_eq!(p1.session.cwd.as_deref(), Some(Path::new("/ws1")));
        assert_eq!(p2.session.title.as_deref(), Some("Title 2"));
        assert!(!p2.session.archived);
        assert_eq!(p2.session.cwd.as_deref(), Some(Path::new("/ws2")));
        assert_eq!(p3.session.title.as_deref(), Some("Title 3"));
        assert!(p3.session.archived);
        assert_eq!(p3.session.cwd.as_deref(), Some(Path::new("/ws3")));
        assert!(
            pdup.diagnostics
                .iter()
                .any(|d| d.code == "malformed_metadata")
        );

        index
            .execute(
                "UPDATE conversation_summaries SET parent_conversation_id='top' WHERE conversation_id='s2'",
                [],
            )
            .unwrap();
        let hidden = reader.parse(by_id("s2"), &ParseOptions::default(), None, &mut |_| {
            panic!("emitted after listed parent appeared")
        });
        assert!(matches!(hidden, Err(Error::Excluded(ref entries)) if entries == ctx.exclusions()));
    }

    #[test]
    fn parse_does_not_leak_unrelated_exclusions_and_reuses_catalog_without_exclusions() {
        let dir = tempfile::tempdir().unwrap();
        let (base_ctx, index) = setup_fts_store(dir.path(), &["s1", "s2"]);
        let top_only = crate::Exclusions::new(
            BTreeSet::from([SessionKey {
                agent: Agent::Antigravity,
                id: "top".into(),
            }]),
            [],
        )
        .unwrap();
        let with_unrelated = crate::Exclusions::new(
            BTreeSet::from([
                SessionKey {
                    agent: Agent::Antigravity,
                    id: "top".into(),
                },
                SessionKey {
                    agent: Agent::Antigravity,
                    id: "unrelated".into(),
                },
            ]),
            [],
        )
        .unwrap();
        let ctx = DiscoveryContext::new(base_ctx.roots.clone(), 0)
            .with_indexing()
            .with_exclusions(with_unrelated);
        index
            .execute_batch(
                "INSERT INTO conversation_summaries VALUES ('s1', NULL, NULL, NULL, 0);
                 INSERT INTO conversation_summaries VALUES ('s2', NULL, NULL, NULL, 1);
                 INSERT INTO conversations_fts VALUES ('s1', -1, 'T1', 0, 'file:///ws1');
                 INSERT INTO conversations_fts VALUES ('s2', -1, 'T2', 0, 'file:///ws2');",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let found = reader.discover(&ctx).unwrap();
        let by_id = |id: &str| found.sessions.iter().find(|s| s.key.id == id).unwrap();
        index
            .execute(
                "UPDATE conversation_summaries SET parent_conversation_id='top' WHERE conversation_id='s2'",
                [],
            )
            .unwrap();
        let hidden = reader.parse(by_id("s2"), &ParseOptions::default(), None, &mut |_| {
            panic!("emitted after listed parent appeared")
        });
        assert!(matches!(hidden, Err(Error::Excluded(ref entries)) if entries == &top_only));

        let open_ctx = DiscoveryContext::new(base_ctx.roots, 0).with_indexing();
        let open_reader = Antigravity::new(&open_ctx);
        let open_found = open_reader.discover(&open_ctx).unwrap();
        let open_by_id = |id: &str| open_found.sessions.iter().find(|s| s.key.id == id).unwrap();
        index
            .execute(
                "UPDATE conversation_summaries SET step_count=1 WHERE conversation_id='s1'",
                [],
            )
            .unwrap();
        metadata::FTS_SCANS.set(0);
        let _ = open_reader
            .parse(
                open_by_id("s1"),
                &ParseOptions::default(),
                None,
                &mut |_| Ok(()),
            )
            .unwrap();
        let _ = open_reader
            .parse(
                open_by_id("s2"),
                &ParseOptions::default(),
                None,
                &mut |_| Ok(()),
            )
            .unwrap();
        assert_eq!(metadata::FTS_SCANS.get(), 1);
    }

    #[test]
    fn populate_summaries_bails_out_cleanly_on_invalid_id_and_recovers_after_fix() {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, index) = setup_fts_store(dir.path(), &["s1", "s2"]);
        index
            .execute_batch(
                "INSERT INTO conversation_summaries VALUES ('s1', NULL, NULL, NULL, 0);
                 INSERT INTO conversation_summaries VALUES ('s2', NULL, NULL, NULL, 1);
                 INSERT INTO conversations_fts VALUES ('s1', -1, 'T1', 0, 'file:///ws1');
                 INSERT INTO conversations_fts VALUES ('s2', -1, 'T2', 0, 'file:///ws2');",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let found = reader.discover(&ctx).unwrap();
        let by_id = |id: &str| found.sessions.iter().find(|s| s.key.id == id).unwrap();

        index
            .execute(
                "INSERT INTO conversation_summaries VALUES ('bad/id', NULL, NULL, NULL, 0)",
                [],
            )
            .unwrap();
        metadata::FTS_SCANS.set(0);
        let _ = reader
            .parse(by_id("s1"), &ParseOptions::default(), None, &mut |_| Ok(()))
            .unwrap();
        let _ = reader
            .parse(by_id("s2"), &ParseOptions::default(), None, &mut |_| Ok(()))
            .unwrap();
        assert_eq!(metadata::FTS_SCANS.get(), 2);

        index
            .execute(
                "DELETE FROM conversation_summaries WHERE conversation_id='bad/id'",
                [],
            )
            .unwrap();
        metadata::FTS_SCANS.set(0);
        let _ = reader
            .parse(by_id("s1"), &ParseOptions::default(), None, &mut |_| Ok(()))
            .unwrap();
        let _ = reader
            .parse(by_id("s2"), &ParseOptions::default(), None, &mut |_| Ok(()))
            .unwrap();
        assert_eq!(metadata::FTS_SCANS.get(), 1);
    }

    #[test]
    fn catalog_memo_rechecks_hidden_ancestor_visibility_without_blocking_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let (base_ctx, index) = setup_fts_store(dir.path(), &["child", "sibling"]);
        let secret = dir.path().join("secret.pbtxt");
        fs::write(&secret, "title: \"mid\"\n").unwrap();
        let mid_ann = base_ctx
            .roots
            .antigravity_data
            .join("annotations/mid.pbtxt");
        fs::create_dir_all(mid_ann.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&secret, &mid_ann).unwrap();
        let top_only = crate::Exclusions::new(
            BTreeSet::from([SessionKey {
                agent: Agent::Antigravity,
                id: "top".into(),
            }]),
            [],
        )
        .unwrap();
        let exclusions = crate::Exclusions::new(
            BTreeSet::from([SessionKey {
                agent: Agent::Antigravity,
                id: "top".into(),
            }]),
            [secret],
        )
        .unwrap();
        let ctx = DiscoveryContext::new(base_ctx.roots, 0)
            .with_indexing()
            .with_exclusions(exclusions);
        index
            .execute_batch(
                "INSERT INTO conversation_summaries VALUES ('mid', 'Mid', 'file:///m', 'top', 1);
                 INSERT INTO conversation_summaries VALUES ('child', 'Child', 'file:///c', 'mid', 1);
                 INSERT INTO conversation_summaries VALUES ('sibling', 'Sibling', 'file:///s', NULL, 1);",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let found = reader.discover(&ctx).unwrap();
        let by_id = |id: &str| found.sessions.iter().find(|s| s.key.id == id).unwrap();

        fs::remove_file(&mid_ann).unwrap();
        metadata::FTS_SCANS.set(0);
        let hidden = reader.parse(by_id("child"), &ParseOptions::default(), None, &mut |_| {
            panic!("emitted after hidden intermediate ancestor reopened")
        });
        assert!(matches!(hidden, Err(Error::Excluded(ref entries)) if entries == &top_only));
        let sibling = reader
            .parse(
                by_id("sibling"),
                &ParseOptions::default(),
                None,
                &mut |_| Ok(()),
            )
            .unwrap();
        assert_eq!(sibling.session.title.as_deref(), Some("Sibling"));
        assert_eq!(metadata::FTS_SCANS.get(), 0);
    }

    #[test]
    fn native_link_to_reopened_hidden_ancestor_rechecks_summary_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let (base_ctx, index) = setup_fts_store(dir.path(), &["child"]);
        let child_db =
            rusqlite::Connection::open(native_database(&base_ctx.roots.antigravity_data, "child"))
                .unwrap();
        child_db
            .execute_batch(
                "CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB);
                 INSERT INTO trajectory_metadata_blob VALUES ('main', X'32036d6964');",
            )
            .unwrap();
        let secret = dir.path().join("secret.pbtxt");
        fs::write(&secret, "title: \"mid\"\n").unwrap();
        let mid_ann = base_ctx
            .roots
            .antigravity_data
            .join("annotations/mid.pbtxt");
        fs::create_dir_all(mid_ann.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&secret, &mid_ann).unwrap();
        let top_only = crate::Exclusions::new(
            BTreeSet::from([SessionKey {
                agent: Agent::Antigravity,
                id: "top".into(),
            }]),
            [],
        )
        .unwrap();
        let exclusions = crate::Exclusions::new(
            BTreeSet::from([SessionKey {
                agent: Agent::Antigravity,
                id: "top".into(),
            }]),
            [secret],
        )
        .unwrap();
        let ctx = DiscoveryContext::new(base_ctx.roots, 0)
            .with_indexing()
            .with_exclusions(exclusions);
        index
            .execute_batch(
                "INSERT INTO conversation_summaries VALUES ('mid', 'Mid', 'file:///m', 'top', 1);
                 INSERT INTO conversation_summaries VALUES ('child', 'Child', 'file:///c', NULL, 1);",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let found = reader.discover(&ctx).unwrap();
        let raw_child = found.sessions.iter().find(|s| s.key.id == "child").unwrap();

        fs::remove_file(&mid_ann).unwrap();
        let hidden = reader.parse(raw_child, &ParseOptions::default(), None, &mut |_| {
            panic!("emitted after native-linked hidden ancestor reopened")
        });
        assert!(matches!(hidden, Err(Error::Excluded(ref entries)) if entries == &top_only));
        assert_eq!(reader.transcript(raw_child), None);
        assert!(reader.drifted(raw_child));
    }

    #[test]
    fn catalog_and_indexed_parent_agree_on_duplicate_parent_rows() {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, index) = setup_fts_store(dir.path(), &["dup"]);
        index
            .execute_batch(
                "INSERT INTO conversation_summaries VALUES ('dup', NULL, NULL, NULL, 1);
                 INSERT INTO conversation_summaries VALUES ('dup', NULL, NULL, 'top', 1);
                 INSERT INTO conversation_summaries VALUES ('blob-dup', NULL, NULL, 'visible', 1);
                 INSERT INTO conversation_summaries VALUES ('blob-dup', NULL, NULL, CAST('blob-dup' AS BLOB), 1);
                 INSERT INTO conversation_summaries VALUES ('cp-dup', NULL, NULL, NULL, 1);
                 INSERT INTO conversation_parents VALUES ('cp-dup', 'visible');
                 INSERT INTO conversation_parents VALUES ('cp-dup', X'0102');",
            )
            .unwrap();
        let reader = Antigravity::new(&ctx);
        let strict_found = reader.discover(&ctx).unwrap();
        assert!(strict_found.sessions.iter().all(|s| s.key.id != "dup"));

        let open_ctx =
            DiscoveryContext::new(ctx.roots.clone(), 0).with_exclusions(ctx.exclusions().clone());
        let non_strict_found = Antigravity::new(&open_ctx).discover(&open_ctx).unwrap();
        assert!(non_strict_found.sessions.iter().all(|s| s.key.id != "dup"));

        let policy = Policy::new(&reader, &ctx, None, None).unwrap();
        let db = ctx.roots.antigravity_data.join("conversation_summaries.db");
        let (snap, _) = snapshot_summaries(&policy, &db, None)
            .ok()
            .unwrap()
            .unwrap();
        let conn = sqlite::open(&snap).unwrap();
        let ids = serde_json::json!(["dup", "blob-dup", "cp-dup"]).to_string();
        let (catalog, status) = metadata::catalog_with_status(&conn, &ids, true).unwrap();
        assert!(!status.any_failed());
        assert_eq!(catalog["dup"].parent.as_deref(), Some("top"));
        assert!(catalog["blob-dup"].parent.is_some());
        assert!(catalog["cp-dup"].parent.is_some());
        assert!(metadata::indexed_parent(&policy, &db, Some(&snap), "blob-dup").is_err());
        assert!(metadata::indexed_parent(&policy, &db, Some(&snap), "cp-dup").is_err());
        let no_excl_ctx = DiscoveryContext::new(ctx.roots.clone(), 0).with_indexing();
        let no_excl_reader = Antigravity::new(&no_excl_ctx);
        let policy_with_catalog = Policy::new(&no_excl_reader, &no_excl_ctx, None, None).unwrap();
        let mut diagnostics = Vec::new();
        let version = fingerprint(&sqlite::dependencies(&db)).unwrap();
        policy_with_catalog
            .summary_ids(&snap, &version, &mut diagnostics)
            .unwrap();
        assert_eq!(
            metadata::indexed_parent(&policy_with_catalog, &db, Some(&snap), "dup")
                .unwrap()
                .as_deref(),
            Some("top")
        );
        assert!(
            metadata::indexed_parent(&policy_with_catalog, &db, Some(&snap), "blob-dup").is_err()
        );
        assert!(
            metadata::indexed_parent(&policy_with_catalog, &db, Some(&snap), "cp-dup").is_err()
        );
    }

    #[test]
    fn targeted_archive_discovery_skips_unrelated_companions_and_keeps_exclusions() {
        let dir = tempfile::tempdir().unwrap();
        let archive = fs::canonicalize(dir.path()).unwrap().join("archive");
        let blocked_dir = archive.join("blocked-dir");
        let jsonl_dir = archive.join("batch.jsonl");
        fs::create_dir_all(&blocked_dir).unwrap();
        let line = "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"content\":\"prompt\"}\n";
        fs::write(archive.join("target.jsonl"), line).unwrap();
        fs::write(archive.join("unrelated.jsonl"), line).unwrap();
        fs::write(blocked_dir.join("target.jsonl"), line).unwrap();

        let mut roots = crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        roots.archive = Some(archive.clone());
        let ag = &roots.antigravity_data;
        let unrelated_db = ag.join("conversations/unrelated.db");
        let unrelated_meta = archive.join("unrelated/meta.json");
        let unrelated_settings = archive.join("unrelated.settings.json");
        let target_key = SessionKey {
            agent: Agent::Antigravity,
            id: "target".into(),
        };
        let base_exclusions = crate::Exclusions::new(
            BTreeSet::new(),
            [
                blocked_dir.clone(),
                unrelated_db,
                unrelated_meta,
                unrelated_settings,
            ],
        )
        .unwrap();
        let ctx = DiscoveryContext::new(roots.clone(), 0).with_exclusions(base_exclusions);
        let found = Antigravity::new(&ctx)
            .inventory(&ctx, None, Some(&target_key))
            .unwrap();
        assert_eq!(found.discovery.sessions.len(), 1);
        assert_eq!(
            found.discovery.sessions[0].source,
            archive.join("target.jsonl").to_string_lossy()
        );
        let blocked_exclusions =
            crate::Exclusions::new(BTreeSet::new(), [blocked_dir.clone()]).unwrap();
        assert_eq!(found.matches.entries, blocked_exclusions);

        fs::remove_file(archive.join("target.jsonl")).unwrap();
        fs::create_dir_all(&jsonl_dir).unwrap();
        fs::write(jsonl_dir.join("target.jsonl"), line).unwrap();
        let nested_found = Antigravity::new(&ctx)
            .inventory(&ctx, None, Some(&target_key))
            .unwrap();
        assert_eq!(nested_found.discovery.sessions.len(), 1);
        assert_eq!(
            nested_found.discovery.sessions[0].source,
            jsonl_dir.join("target.jsonl").to_string_lossy()
        );
        assert_eq!(nested_found.matches.entries, blocked_exclusions);

        fs::remove_dir_all(&jsonl_dir).unwrap();
        fs::write(archive.join("target.jsonl"), line).unwrap();

        let target_meta = archive.join("target/meta.json");
        let target_exclusions =
            crate::Exclusions::new(BTreeSet::new(), [blocked_dir, target_meta]).unwrap();
        let target_ctx =
            DiscoveryContext::new(roots.clone(), 0).with_exclusions(target_exclusions.clone());
        let blocked_target = Antigravity::new(&target_ctx)
            .inventory(&target_ctx, None, Some(&target_key))
            .unwrap();
        assert!(blocked_target.discovery.sessions.is_empty());
        assert_eq!(blocked_target.matches.entries, target_exclusions);

        let root_ctx = DiscoveryContext::new(roots, 0)
            .with_exclusions(crate::Exclusions::new(BTreeSet::new(), [archive.clone()]).unwrap());
        let blocked_root = Antigravity::new(&root_ctx)
            .inventory(&root_ctx, None, Some(&target_key))
            .unwrap();
        assert!(blocked_root.discovery.sessions.is_empty());
        assert!(
            blocked_root
                .matches
                .entries
                .entries()
                .contains(&archive.display().to_string())
        );
    }
}
