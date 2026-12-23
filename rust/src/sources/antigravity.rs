//! Antigravity CLI conversations: native `conversations/<id>.db` steps when present, otherwise the
//! exported transcripts, with `conversation_summaries.db` and `annotations/*.pbtxt` companions.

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
    sqlite,
    value::{diagnostic, fingerprint, io},
};
use crate::{
    Agent, Diagnostic, DiscoveryContext, Entry, EntryOrigin, Error, Result, Session, SessionKey,
    Timestamp, TitleOrigin,
};
use metadata::{
    Annotation, Summary, malformed_metadata, needs_recheck, read_annotation, read_summary,
    resolve_cwd, snapshot_summaries, workspace_mapping_files,
};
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

/// Reads Antigravity CLI conversations and their companion metadata. Export-only sessions support
/// byte-offset tail reads; sessions with a native conversation database are read whole.
pub struct Antigravity {
    staging: Option<PathBuf>,
    archive: Option<PathBuf>,
    now_ms: Timestamp,
}

impl Antigravity {
    pub fn new(ctx: &DiscoveryContext) -> Self {
        Self {
            staging: None,
            archive: ctx.roots.archive.clone(),
            now_ms: ctx.now_ms,
        }
    }

    /// Takes database snapshots inside `staging`, a private `0700` directory.
    pub(crate) fn with_staging(ctx: &DiscoveryContext, staging: &Path) -> Self {
        Self {
            staging: Some(staging.into()),
            archive: ctx.roots.archive.clone(),
            now_ms: ctx.now_ms,
        }
    }

    const fn standalone(now_ms: Timestamp) -> Self {
        Self {
            staging: None,
            archive: None,
            now_ms,
        }
    }

    fn archived(&self, path: &Path) -> bool {
        self.archive.as_ref().is_some_and(|a| path.starts_with(a))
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
    match fs::symlink_metadata(path) {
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

fn pick_transcript(session_dir: &Path) -> std::result::Result<Option<PathBuf>, Diagnostic> {
    let sysgen = session_dir.join(".system_generated");
    if !check_regular_dir(&sysgen)? {
        return Ok(None);
    }
    let logs = sysgen.join("logs");
    if !check_regular_dir(&logs)? {
        return Ok(None);
    }
    for name in ["transcript_full.jsonl", "transcript.jsonl"] {
        let candidate = logs.join(name);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.is_file() => return Ok(Some(candidate)),
            Ok(_) => {
                return Err(unavailable(
                    &candidate,
                    "Antigravity transcript is not a regular file",
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(unavailable(
                    &candidate,
                    "Antigravity transcript metadata could not be read",
                ));
            }
        }
    }
    Ok(None)
}

fn walk_archive(root: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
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
            let ty = entry.file_type().map_err(|e| io(&entry.path(), e))?;
            if ty.is_dir() {
                dirs.push(entry.path());
            } else if ty.is_file() && entry.path().extension().is_some_and(|ext| ext == "jsonl") {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    Ok(())
}

fn session_id_from_path(path: &Path) -> String {
    if let Some(logs) = path.parent()
        && logs.file_name().is_some_and(|n| n == "logs")
        && let Some(sysgen) = logs.parent()
        && sysgen.file_name().is_some_and(|n| n == ".system_generated")
        && let Some(dir) = sysgen.parent()
        && let Some(id) = dir.file_name().and_then(|n| n.to_str())
        && !id.is_empty()
    {
        return id.to_owned();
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

struct Dependencies<'a> {
    transcript: &'a Path,
    annotation: Option<&'a Path>,
    database: Option<&'a Path>,
    native: Option<&'a Path>,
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

// `Dependencies::from_raw` decodes this order, and indexers persist it inside `RawSession`.
fn live_dependencies(root: &Path, id: &str, transcript: PathBuf) -> Vec<PathBuf> {
    let sibling = ["transcript_full.jsonl", "transcript.jsonl"]
        .into_iter()
        .map(|name| export_logs(root, id).join(name))
        .filter(|path| *path != transcript)
        .collect::<Vec<_>>();
    let mut dependencies = vec![
        transcript,
        root.join("annotations").join(format!("{id}.pbtxt")),
    ];
    dependencies.extend(sqlite::dependencies(
        &root.join("conversation_summaries.db"),
    ));
    dependencies.extend(sqlite::dependencies(&native_database(root, id)));
    dependencies.extend(sibling);
    dependencies.extend(workspace_mapping_files(root));
    dependencies
}

fn is_native_database(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "db")
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|dir| dir == "conversations")
}

impl<'a> Dependencies<'a> {
    fn from_raw(raw: &'a RawSession) -> Result<Self> {
        match raw.dependencies.as_slice() {
            [transcript] => Ok(Self {
                transcript,
                annotation: None,
                database: None,
                native: None,
            }),
            [transcript, annotation, database, rest @ ..] => Ok(Self {
                transcript,
                annotation: Some(annotation),
                database: Some(database),
                native: rest
                    .iter()
                    .map(PathBuf::as_path)
                    .find(|path| is_native_database(path)),
            }),
            _ => Err(Error::InvalidArgument(
                "Antigravity source has invalid dependencies".into(),
            )),
        }
    }

    fn data_root(&self) -> Option<&Path> {
        self.database.and_then(Path::parent)
    }
}

struct Metadata {
    annotation: Annotation,
    summary: Summary,
    diagnostics: Vec<Diagnostic>,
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

fn open_native(
    database: &Path,
    staging: Option<&Path>,
) -> std::result::Result<(Arc<PrivateSnapshot>, rusqlite::Connection), NativeFailure> {
    const UNREAD: &str = "Antigravity native conversation could not be read";
    let (snapshot, _) = sqlite::snapshot_at(database, staging)
        .map_err(|_| NativeFailure::new(database, UNREAD, true))?;
    let connection = sqlite::open(&snapshot)
        .and_then(|connection| native::check(&connection).map(|()| connection))
        .map_err(|_| NativeFailure::new(database, UNREAD, false))?;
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

fn native_state<'a>(deps: &Dependencies<'a>) -> Native<'a> {
    let Some(database) = deps.native else {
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

struct Prepared {
    session: Session,
    origin: Option<EntryOrigin>,
    step_count: Option<u64>,
    diagnostics: Vec<Diagnostic>,
    recheck: bool,
}

impl Antigravity {
    fn metadata(&self, deps: &Dependencies<'_>, raw: &RawSession, id: &str) -> Metadata {
        let (annotation, ann_diag) = deps
            .annotation
            .map_or_else(|| (Annotation::default(), None), read_annotation);
        let (summary, db_diag) = deps.database.map_or_else(
            || (Summary::default(), None),
            |db| read_summary(db, raw.snapshot.as_ref(), self.staging.as_deref(), id),
        );
        Metadata {
            annotation,
            summary,
            diagnostics: ann_diag.into_iter().chain(db_diag).collect(),
        }
    }

    fn session(
        &self,
        key: SessionKey,
        path: &Path,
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
            source_updated_at: None,
            cwd,
            branch: None,
            started_at: None,
            updated_at: None,
            parent: summary.parent.map(|pid| SessionKey {
                agent: Agent::Antigravity,
                id: pid,
            }),
            source: raw.source.clone(),
            archived: self.archived(path) || annotation.archived || summary.archived,
        }
    }

    fn prepare(
        &self,
        raw: &RawSession,
        deps: &Dependencies<'_>,
        id: &str,
        seed: Option<Session>,
        native_cwd: impl FnOnce() -> std::result::Result<Option<PathBuf>, Diagnostic>,
    ) -> Prepared {
        let Metadata {
            annotation,
            summary,
            mut diagnostics,
        } = self.metadata(deps, raw, id);
        let origin = summary.subagent.then_some(EntryOrigin::Subagent);
        let step_count = summary.step_count;
        let session = seed.unwrap_or_else(|| {
            let (cwd, cwd_diagnostics) = resolve_cwd(deps.data_root(), id, &summary, native_cwd);
            diagnostics.extend(cwd_diagnostics);
            let key = SessionKey {
                agent: Agent::Antigravity,
                id: id.to_owned(),
            };
            self.session(key, deps.transcript, raw, annotation, summary, cwd)
        });
        Prepared {
            recheck: needs_recheck(&diagnostics),
            session,
            origin,
            step_count,
            diagnostics,
        }
    }

    fn unreadable(
        &self,
        raw: &RawSession,
        deps: &Dependencies<'_>,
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

    fn parse_native(
        &self,
        raw: &RawSession,
        deps: &Dependencies<'_>,
        database: &Path,
        connection: &rusqlite::Connection,
        id: &str,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        let transaction = connection.unchecked_transaction()?;
        let path = deps.transcript;
        let Prepared {
            mut session,
            origin,
            step_count,
            mut diagnostics,
            recheck,
        } = self.prepare(raw, deps, id, None, || {
            native::workspace(&transaction).map_err(|_| {
                malformed_metadata(
                    database,
                    "Antigravity native workspace could not be decoded",
                )
            })
        });
        let logs = Logs::read(path.parent().unwrap_or(path), self.now_ms);
        diagnostics.extend(logs.diagnostics());
        session.source_updated_at = std::iter::once(path.to_path_buf())
            .chain(sqlite::dependencies(database))
            .filter_map(|dependency| fs::symlink_metadata(dependency).ok())
            .filter(fs::Metadata::is_file)
            .map(|meta| modified_ms(&meta))
            .max();
        let mut emitter = Emitter {
            origin,
            derive_title: true,
            index: 0,
        };
        let read = native::read(&transaction, &logs, &mut |step| {
            emitter.record(&mut session, 0, &step.into_record(), emit)
        })?;
        if read.malformed != 0 {
            diagnostics.push(malformed_records(
                database,
                &format!(
                    "{} Antigravity native steps could not be decoded",
                    read.malformed
                ),
            ));
        }
        if read.unverified != 0 {
            diagnostics.push(unsupported_transcript(
                database,
                &format!(
                    "{} Antigravity native steps could not be fully verified",
                    read.unverified
                ),
            ));
        }
        if read.gaps || step_count.is_some_and(|count| count != read.count) {
            diagnostics.push(unsupported_transcript(
                database,
                "Antigravity native steps differ from the recorded trajectory",
            ));
        }
        Ok(whole_read(
            session,
            diagnostics,
            logs.recheck() || recheck,
            Counts {
                entries: emitter.index,
                malformed: read.malformed,
            },
        ))
    }

    fn parse_impl(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        let deps = Dependencies::from_raw(raw)?;
        let path = deps.transcript;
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
                match open_native(database, self.staging.as_deref()) {
                    Ok((_snapshot, connection)) => {
                        return self.parse_native(raw, &deps, database, &connection, &id, emit);
                    }
                    Err(failure) => Some(failure),
                }
            }
        };
        let Some(failure) = native_failure else {
            return self.parse_export(raw, &deps, &id, options, observer, emit);
        };
        if fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(self.unreadable(raw, &deps, &id, failure));
        }
        let mut parsed = self.parse_export(raw, &deps, &id, options, observer, emit)?;
        parsed.diagnostics.push(failure.diagnostic);
        parsed.complete = false;
        parsed.recheck |= failure.transient;
        Ok(parsed)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Keep the single pass over one open file together"
    )]
    fn parse_export(
        &self,
        raw: &RawSession,
        deps: &Dependencies<'_>,
        id: &str,
        options: &ParseOptions,
        mut observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        let path = deps.transcript;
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
        // Only the per-session annotation belongs in ResumeGuard companions; the shared
        // conversation_summaries.db changes on every unrelated session turn.
        let companions = if let Some(annotation) = deps.annotation {
            fingerprint(&[annotation.to_path_buf()])?.signature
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
        if options
            .seed_session
            .as_ref()
            .is_some_and(|seed| seed.key != key)
        {
            return Err(Error::ResumeRejected);
        }
        if let Some(observer) = observer.as_deref_mut() {
            observer
                .verify_prefix(&mut file, offset)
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
        session.source_updated_at = Some(modified_ms(&metadata));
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
        let is_recent = recent(&metadata, self.now_ms);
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

fn list_live_dirs(brain: &Path, diagnostics: &mut Vec<Diagnostic>) -> Vec<PathBuf> {
    let mut live_dirs = Vec::new();
    let Ok(meta) = fs::symlink_metadata(brain) else {
        diagnostics.push(unavailable(brain, STORE_ENUMERATION));
        return live_dirs;
    };
    if !meta.is_dir() {
        diagnostics.push(unavailable(brain, STORE_ENUMERATION));
        return live_dirs;
    }
    let Ok(entries) = fs::read_dir(brain) else {
        diagnostics.push(unavailable(brain, STORE_ENUMERATION));
        return live_dirs;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            diagnostics.push(unavailable(brain, STORE_ENUMERATION));
            continue;
        };
        let path = entry.path();
        match entry.file_type() {
            Ok(ty) if ty.is_dir() => live_dirs.push(path),
            Ok(_) => {}
            Err(_) => diagnostics.push(unavailable(
                &path,
                "Session directory metadata could not be read",
            )),
        }
    }
    live_dirs.sort();
    live_dirs
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

struct Live<'a> {
    root: &'a Path,
    summaries: PathBuf,
    summaries_dependencies: Vec<PathBuf>,
    staging: Option<&'a Path>,
    lookup: Option<&'a dyn DiscoveryLookup>,
    snapshot: LazySnapshot,
}

impl Live<'_> {
    fn candidate(
        &mut self,
        id: String,
        transcript: PathBuf,
        native: Option<&Path>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Option<Candidate> {
        let source = native.map_or_else(|| transcript.clone(), Path::to_path_buf);
        let dependencies = live_dependencies(self.root, &id, transcript);
        let (Ok(mut fp), Ok(modified)) = (fingerprint(&dependencies), modified_ns(&source)) else {
            diagnostics.push(unavailable(&source, SESSION_METADATA));
            return None;
        };
        let key = SessionKey {
            agent: Agent::Antigravity,
            id,
        };
        let source = source.to_string_lossy().into_owned();
        let known = self
            .lookup
            .and_then(|lookup| lookup.known(&source))
            .is_some_and(|known| known.key == key && known.fingerprint == fp);
        let snapshot = if known {
            None
        } else if let Some((snap, snap_fp)) =
            self.snapshot
                .acquire(&self.summaries, self.staging, diagnostics)
        {
            if fingerprint(&self.summaries_dependencies).ok().as_ref() == Some(snap_fp) {
                Some(Arc::clone(snap))
            } else {
                if let Ok(refreshed) = fingerprint(&dependencies) {
                    fp = refreshed;
                }
                None
            }
        } else {
            None
        };
        Some(Candidate {
            live: true,
            modified,
            raw: RawSession {
                key,
                source,
                dependencies,
                fingerprint: fp,
                snapshot,
            },
        })
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum NativeKind {
    Database,
    Legacy,
    Irregular,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct NativeConversation {
    id: String,
    path: PathBuf,
    kind: NativeKind,
}

fn native_conversations(
    conversations: &Path,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<NativeConversation> {
    let entries = match check_regular_dir(conversations) {
        Ok(false) => return Vec::new(),
        Ok(true) => fs::read_dir(conversations),
        Err(diag) => {
            diagnostics.push(diag);
            return Vec::new();
        }
    };
    let Ok(entries) = entries else {
        diagnostics.push(unavailable(conversations, NATIVE_ENUMERATION));
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            diagnostics.push(unavailable(conversations, NATIVE_ENUMERATION));
            continue;
        };
        let path = entry.path();
        let kind = match path.extension().and_then(|ext| ext.to_str()) {
            Some("db") => NativeKind::Database,
            Some("pb") => NativeKind::Legacy,
            _ => continue,
        };
        let Some(id) = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|id| valid_id(id))
        else {
            diagnostics.push(unavailable(
                &path,
                "Antigravity native conversation name is not a valid session id",
            ));
            continue;
        };
        match entry.file_type() {
            Ok(file_type) if file_type.is_file() => found.push(NativeConversation {
                id: id.to_owned(),
                path,
                kind,
            }),
            Ok(_) => found.push(NativeConversation {
                id: id.to_owned(),
                path,
                kind: NativeKind::Irregular,
            }),
            Err(_) => diagnostics.push(unavailable(&path, SESSION_METADATA)),
        }
    }
    found.sort();
    found
}

fn discover_archived(
    archive: &Path,
    lookup: Option<&dyn DiscoveryLookup>,
    chosen: &mut BTreeMap<String, Candidate>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut archived_files = Vec::new();
    let failed = match fs::symlink_metadata(archive) {
        Ok(meta) if meta.is_dir() => walk_archive(archive, &mut archived_files).is_err(),
        Ok(_) => true,
        Err(err) => err.kind() != std::io::ErrorKind::NotFound,
    };
    if failed {
        diagnostics.push(unavailable(archive, "Archive could not be enumerated"));
    }
    for path in archived_files {
        let source = path.to_string_lossy().into_owned();
        let dependencies = vec![path.clone()];
        let Ok(fp) = fingerprint(&dependencies) else {
            diagnostics.push(unavailable(&path, SESSION_METADATA));
            continue;
        };
        let cached = lookup
            .and_then(|l| l.known(&source))
            .filter(|k| k.key.agent == Agent::Antigravity && k.fingerprint == fp);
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
        let id = cached.map_or_else(|| session_id_from_path(&path), |k| k.key.id);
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
}

enum LazySnapshot {
    Pending,
    Ready(Arc<PrivateSnapshot>, Fingerprint),
    Absent,
    Failed,
}

impl LazySnapshot {
    fn acquire(
        &mut self,
        database: &Path,
        staging: Option<&Path>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Option<(&Arc<PrivateSnapshot>, &Fingerprint)> {
        if matches!(self, Self::Pending) {
            *self = match snapshot_summaries(database, staging) {
                Ok(Some((snap, fp))) => Self::Ready(snap, fp),
                Ok(None) => Self::Absent,
                Err(failure) => {
                    diagnostics.push(failure);
                    Self::Failed
                }
            };
        }
        match self {
            Self::Ready(snap, fp) => Some((snap, fp)),
            _ => None,
        }
    }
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
        if ctx.roots.antigravity_data.as_os_str().is_empty() {
            return Ok(Discovery {
                sessions: Vec::new(),
                diagnostics: vec![unavailable(&ctx.roots.antigravity_data, STORE_ENUMERATION)],
                advisories: Vec::new(),
                complete_agents: BTreeSet::new(),
            });
        }
        let root = ctx.roots.antigravity_data.as_path();
        let brain = root.join("brain");
        let summaries = root.join("conversation_summaries.db");
        let mut live = Live {
            root,
            summaries_dependencies: sqlite::dependencies(&summaries),
            summaries,
            staging: self.staging.as_deref(),
            lookup,
            snapshot: LazySnapshot::Pending,
        };
        let mut diagnostics = Vec::new();
        let mut chosen: BTreeMap<String, Candidate> = BTreeMap::new();

        for dir in list_live_dirs(&brain, &mut diagnostics) {
            let Some(id) = dir.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
                diagnostics.push(unavailable(
                    &dir,
                    "Session directory name is not valid UTF-8",
                ));
                continue;
            };
            let transcript = match pick_transcript(&dir) {
                Ok(Some(path)) => path,
                Ok(None) => continue,
                Err(diag) => {
                    diagnostics.push(diag);
                    continue;
                }
            };
            if let Some(candidate) = live.candidate(id.clone(), transcript, None, &mut diagnostics)
            {
                chosen.insert(id, candidate);
            }
        }

        let natives = native_conversations(&root.join("conversations"), &mut diagnostics);
        let unexported: Vec<_> = natives
            .iter()
            .filter(|native| {
                native.kind == NativeKind::Database && !chosen.contains_key(&native.id)
            })
            .collect();
        for native in unexported {
            let transcript = export_logs(root, &native.id).join("transcript_full.jsonl");
            if let Some(candidate) = live.candidate(
                native.id.clone(),
                transcript,
                Some(&native.path),
                &mut diagnostics,
            ) {
                chosen.insert(native.id.clone(), candidate);
            }
        }
        if let Some(archive) = &self.archive {
            discover_archived(archive, lookup, &mut chosen, &mut diagnostics);
        }
        diagnostics.extend(
            natives
                .iter()
                .filter(|native| !chosen.contains_key(&native.id))
                .filter_map(|native| match native.kind {
                    NativeKind::Database => None,
                    NativeKind::Legacy => Some(unsupported_transcript(
                        &native.path,
                        "Antigravity legacy conversation has no readable export",
                    )),
                    NativeKind::Irregular => Some(unavailable(
                        &native.path,
                        "Antigravity native conversation is not a regular file",
                    )),
                }),
        );

        let complete_agents = if diagnostics.is_empty() {
            BTreeSet::from([Agent::Antigravity])
        } else {
            BTreeSet::new()
        };
        Ok(Discovery {
            sessions: chosen.into_values().map(|c| c.raw).collect(),
            diagnostics,
            advisories: Vec::new(),
            complete_agents,
        })
    }

    fn parse(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        self.parse_impl(raw, options, observer, emit)
    }

    fn transcript<'a>(&self, raw: &'a RawSession) -> Option<&'a Path> {
        let deps = Dependencies::from_raw(raw).ok()?;
        match native_state(&deps) {
            Native::Absent => Some(deps.transcript),
            Native::Readable(_) | Native::Unreadable(_) => None,
        }
    }

    fn drifted(&self, raw: &RawSession) -> bool {
        fingerprint(&raw.dependencies).map_or(true, |current| current != raw.fingerprint)
    }
}

pub(crate) fn parse_file_from_offset(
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
    let reader = Antigravity::standalone(now_ms);
    let raw = RawSession {
        key: SessionKey {
            agent: Agent::Antigravity,
            id: String::new(),
        },
        source: path.to_string_lossy().into_owned(),
        dependencies: vec![path.to_path_buf()],
        fingerprint: Fingerprint {
            signature: String::new(),
            title_mark: None,
        },
        snapshot: None,
    };
    reader.parse_impl(&raw, options, observer, emit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_offset_read_is_rejected_at_offset_zero() {
        let err = parse_file_from_offset(
            Path::new("/tmp/session.jsonl.zst"),
            &ParseOptions::default(),
            0,
            None,
            &mut |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));
    }
}
