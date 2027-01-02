use super::{
    Agent, Annotation, Antigravity, Arc, BTreeMap, BTreeSet, Candidate, Counts, Dependencies,
    Diagnostic, Discovery, DiscoveryContext, DiscoveryLookup, Error, Fingerprint, Guard, Lineage,
    Metadata, NATIVE_ENUMERATION, Native, ParsedSession, Path, PathBuf, PrivateSnapshot,
    RawSession, Result, SESSION_METADATA, STORE_ENUMERATION, SessionKey, Summary,
    check_regular_dir, discover_archived, export_logs, fingerprint, fs, malformed_metadata,
    metadata, modified_ms, native, native_database, native_state, pick_transcript, read_annotation,
    read_summary, session_id_from_path, snapshot_summaries, sqlite, unavailable,
    unsupported_transcript, valid_id, visible_lineage, whole_read, workspace_mapping_files,
};
use crate::{ExclusionMatches, sources::ConversationLinks};
use metadata::{Workspaces, metadata_unavailable};
use serde_json::json;
use std::{
    cell::{Cell, OnceCell, RefCell},
    os::unix::fs::MetadataExt,
    path::Component,
    sync::Mutex,
    time::{Duration, SystemTime},
};
type Mappings = (Workspaces, Vec<Diagnostic>);

#[derive(Clone)]
struct NativeLineage {
    version: Fingerprint,
    links: Lineage,
    settled: bool,
}

struct SharedMemo {
    version: Fingerprint,
    ids: BTreeSet<String>,
    hidden_ancestors: BTreeMap<String, String>,
    mappings: Option<Arc<Mappings>>,
}

#[derive(Clone)]
struct CatalogMemo {
    version: Fingerprint,
    summaries: Arc<metadata::Catalog>,
    hidden_index: Arc<Vec<String>>,
}

struct SummaryIds {
    hidden: Vec<String>,
    visible: Vec<String>,
    has_invalid: bool,
}

pub(super) struct Memo {
    shared: Option<SharedMemo>,
    catalog: Option<CatalogMemo>,
    catalog_failed: Option<Fingerprint>,
    native: BTreeMap<String, NativeLineage>,
}

impl Memo {
    fn is_empty(&self) -> bool {
        self.shared.is_none()
            && self.catalog.is_none()
            && self.catalog_failed.is_none()
            && self.native.is_empty()
    }
}

#[derive(Clone)]
pub(super) enum LineageError {
    Diagnostic(Diagnostic),
    Changed,
}

impl From<Diagnostic> for LineageError {
    fn from(diagnostic: Diagnostic) -> Self {
        Self::Diagnostic(diagnostic)
    }
}

const AGENT: Agent = Agent::Antigravity;

pub(super) fn legacy(root: &Path, id: &str) -> PathBuf {
    root.join("conversations").join(format!("{id}.pb"))
}

fn annotation(root: &Path, id: &str) -> PathBuf {
    root.join("annotations").join(format!("{id}.pbtxt"))
}

fn transcripts(root: &Path, id: &str) -> [PathBuf; 2] {
    let logs = export_logs(root, id);
    [
        logs.join("transcript_full.jsonl"),
        logs.join("transcript.jsonl"),
    ]
}

pub(crate) fn top_level_paths(root: &Path, id: &str) -> Vec<PathBuf> {
    let mut paths = sqlite::dependencies(&native_database(root, id));
    paths.extend([annotation(root, id), legacy(root, id)]);
    paths
}

pub(crate) fn brain_dir(root: &Path, id: &str) -> PathBuf {
    root.join("brain").join(id)
}

pub(crate) fn export_paths(root: &Path, id: &str) -> [PathBuf; 2] {
    transcripts(root, id)
}

pub(crate) fn local_paths(root: &Path, id: &str) -> Vec<PathBuf> {
    let mut paths = top_level_paths(root, id);
    paths.extend(export_paths(root, id));
    paths
}

fn check_directories(root: &Path, dir: &Path) -> std::result::Result<bool, Diagnostic> {
    let invalid = || unavailable(dir, "Invalid Antigravity directory path");
    let relative = dir.strip_prefix(root).map_err(|_| invalid())?;
    let mut path = root.to_path_buf();
    if !check_regular_dir(&path)? {
        return Ok(false);
    }
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(invalid());
        };
        path.push(name);
        if !check_regular_dir(&path)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn usable(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => meta.is_file(),
        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
    }
}

/// A later write can keep the fingerprint of files this fresh where timestamps are coarse.
fn settled(paths: &[PathBuf], read: SystemTime) -> bool {
    paths.iter().all(
        |path| match fs::symlink_metadata(path).and_then(|meta| meta.modified()) {
            Ok(written) => read
                .duration_since(written)
                .is_ok_and(|age| age >= Duration::from_secs(2)),
            Err(err) => err.kind() == std::io::ErrorKind::NotFound,
        },
    )
}

fn changed() -> Error {
    Error::InvalidArgument("Antigravity source changed after discovery".into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileState {
    dev: u64,
    ino: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn file_state(path: &Path) -> Result<Option<FileState>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(FileState {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(_) | Err(_) => Err(changed()),
    }
}

fn annotation_fingerprint(deps: &Dependencies) -> Result<Option<Fingerprint>> {
    deps.annotation
        .as_ref()
        .filter(|path| deps.local.iter().any(|local| local == *path))
        .map(|path| fingerprint(std::slice::from_ref(path)))
        .transpose()
}

fn stable_mark(fingerprint: &Fingerprint) -> Option<&str> {
    fingerprint
        .title_mark
        .as_deref()
        .map(|mark| mark.split_once(':').map_or(mark, |(stable, _)| stable))
}

#[derive(Clone, Copy)]
enum WorkspaceCheck<'a> {
    Skip,
    Match(Option<&'a Path>),
}

pub(super) struct Rechecked {
    dependencies: Fingerprint,
    shared: Fingerprint,
    native: Option<Fingerprint>,
    transcripts: Vec<(PathBuf, Option<FileState>)>,
}

pub(super) struct ReadGuard {
    dependencies: Fingerprint,
    native: Option<Fingerprint>,
    annotation: Option<Fingerprint>,
    shared: Fingerprint,
    lineage: Option<Lineage>,
    summary_cwd: Option<PathBuf>,
    fallback_cwd: Option<PathBuf>,
    transcripts: Vec<(PathBuf, Option<FileState>)>,
    drifted_from_discovery: bool,
    advanced: bool,
}

impl ReadGuard {
    pub(super) fn dependencies_changed(&self, raw: &RawSession) -> Result<bool> {
        Ok(fingerprint(&raw.dependencies)? != self.dependencies)
    }

    pub(super) fn advance(&mut self, checked: Rechecked) {
        self.dependencies = checked.dependencies;
        self.shared = checked.shared;
        self.native = checked.native;
        self.transcripts = checked.transcripts;
        self.advanced = true;
    }
}

pub(super) struct Policy<'a> {
    reader: &'a Antigravity,
    ctx: &'a DiscoveryContext,
    pub(super) root: &'a Path,
    pub(super) guard: Guard<'a>,
    pub(super) strict: bool,
    staging: Option<&'a Path>,
    archive: Option<&'a Path>,
    wanted: Option<&'a SessionKey>,
    catalog: RefCell<Option<CatalogMemo>>,
    pub(super) supplement_failed: Cell<bool>,
    pub(super) parents_failed: Cell<bool>,
    pub(super) summary_failure: OnceCell<Diagnostic>,
    hidden_ancestors: RefCell<BTreeMap<String, String>>,
    lineages: RefCell<BTreeMap<String, std::result::Result<Lineage, LineageError>>>,
    native: RefCell<BTreeMap<String, NativeLineage>>,
    pub(super) lookup: Option<&'a dyn DiscoveryLookup>,
    unsaved: RefCell<BTreeMap<String, NativeLineage>>,
    memo: &'a Mutex<Option<Memo>>,
    mappings: OnceCell<Arc<Mappings>>,
    mapping_issues: OnceCell<Vec<Diagnostic>>,
    snapshot: OnceCell<Option<(Arc<PrivateSnapshot>, Fingerprint)>>,
}

impl<'a> Policy<'a> {
    pub(super) fn new(
        reader: &'a Antigravity,
        ctx: &'a DiscoveryContext,
        wanted: Option<&'a SessionKey>,
        lookup: Option<&'a dyn DiscoveryLookup>,
    ) -> Result<Self> {
        if ctx.indexing && ctx.roots != reader.bound.roots {
            return Err(changed());
        }
        Ok(Self {
            reader,
            ctx,
            root: &ctx.roots.antigravity_data,
            guard: Guard::for_discovery(&reader.bound, ctx)?,
            strict: ctx.indexing,
            staging: reader.staging.as_deref(),
            archive: ctx.roots.archive.as_deref(),
            wanted,
            catalog: RefCell::default(),
            supplement_failed: Cell::new(false),
            parents_failed: Cell::new(false),
            summary_failure: OnceCell::new(),
            hidden_ancestors: RefCell::default(),
            lineages: RefCell::default(),
            native: RefCell::default(),
            lookup,
            unsaved: RefCell::default(),
            memo: &reader.memo,
            mappings: OnceCell::new(),
            mapping_issues: OnceCell::new(),
            snapshot: OnceCell::new(),
        })
    }

    pub(super) fn hidden(&self, id: &str) -> bool {
        if self.guard.exclusions().is_empty() {
            return false;
        }
        let listed = self.guard.lists_id(AGENT, id);
        if !valid_id(id) {
            return listed;
        }
        listed
            | self.guard.hides_any(&local_paths(self.root, id))
            | self.staging.map_or_else(
                || self.guard.hides(&std::env::temp_dir()),
                |path| self.guard.hides(path),
            )
    }

    pub(super) fn summaries(&self) -> Option<Arc<metadata::Catalog>> {
        self.catalog
            .borrow()
            .as_ref()
            .map(|catalog| Arc::clone(&catalog.summaries))
    }

    fn has_catalog(&self) -> bool {
        self.catalog.borrow().is_some()
    }

    fn catalog_hides(&self, id: &str) -> bool {
        self.catalog.borrow().as_ref().is_some_and(|catalog| {
            catalog
                .hidden_index
                .binary_search_by(|hidden| hidden.as_str().cmp(id))
                .is_ok()
        })
    }

    pub(super) fn hidden_ancestor(&self, id: &str, ancestor: &str) -> bool {
        let hidden = self.hidden(ancestor);
        if hidden && self.strict && self.wanted.is_none() && self.has_catalog() {
            self.hidden_ancestors
                .borrow_mut()
                .insert(id.to_owned(), ancestor.to_owned());
        }
        hidden
    }

    fn read_lineage(
        &self,
        id: &str,
        summaries: Option<&PrivateSnapshot>,
        keep: Option<&mut Option<Arc<PrivateSnapshot>>>,
    ) -> std::result::Result<Lineage, LineageError> {
        let parent = metadata::indexed_parent(
            self,
            &self.root.join("conversation_summaries.db"),
            summaries,
            id,
        )?;
        let indexed = Lineage { parent, root: None };
        if indexed
            .parent
            .as_deref()
            .is_some_and(|parent| self.guard.lists_id(AGENT, parent))
        {
            return Ok(indexed);
        }
        let directory = check_directories(self.root, &self.root.join("conversations"));
        if !self.guard.exclusions().has_session_ids() && directory.is_err() {
            return Ok(indexed);
        }
        if !directory? {
            return Ok(indexed);
        }
        let database = native_database(self.root, id);
        let unreadable = || {
            LineageError::Diagnostic(metadata_unavailable(
                &database,
                "Antigravity trajectory metadata could not be read",
            ))
        };
        if sqlite::regular(&database)
            .map_err(|_| unreadable())?
            .is_none()
        {
            return Ok(indexed);
        }
        if keep.is_none()
            && !self.guard.hides_any(&sqlite::dependencies(&database))
            && let Some((read, supplied)) = self.unchanged_lineage(id, &database)
        {
            let links = read.links.clone();
            self.remember(id, read, supplied);
            return Ok(links.with_index(indexed.parent));
        }
        let started = SystemTime::now();
        let (snapshot, version) = sqlite::guarded_snapshot(&database, self.staging, &self.guard)
            .map_err(|err| {
                if sqlite::transient_change(&err) {
                    LineageError::Changed
                } else {
                    unreadable()
                }
            })?;
        let connection = sqlite::open(&snapshot).map_err(|_| unreadable())?;
        let lineage = Lineage::read(&connection, id).map_err(|_| {
            LineageError::Diagnostic(malformed_metadata(
                &database,
                "Antigravity trajectory metadata could not be decoded",
            ))
        })?;
        if let Some(keep) = keep {
            *keep = Some(snapshot);
        } else {
            let read = NativeLineage {
                version,
                links: lineage.clone(),
                settled: settled(&sqlite::dependencies(&database), started),
            };
            self.remember(id, read, false);
        }
        Ok(lineage.with_index(indexed.parent))
    }

    /// Returns the links of an unchanged database, and whether the lookup supplied them.
    fn unchanged_lineage(&self, id: &str, database: &Path) -> Option<(NativeLineage, bool)> {
        let known = self.lookup.and_then(|lookup| lookup.known_links(database));
        let memo = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|memo| memo.native.get(id).cloned());
        if known.is_none() && memo.is_none() {
            return None;
        }
        let current = fingerprint(&sqlite::dependencies(database)).ok()?;
        let known = known.and_then(|links| Lineage::from_saved(id, database, &current, links));
        if let Some(read) = memo.filter(|read| read.version == current) {
            let supplied = known.is_some_and(|links| links == read.links);
            return Some((read, supplied));
        }
        let read = NativeLineage {
            version: current,
            links: known?,
            settled: true,
        };
        Some((read, true))
    }

    fn remember(&self, id: &str, read: NativeLineage, supplied: bool) {
        if !supplied && read.settled && self.lookup.is_some_and(DiscoveryLookup::wants_links) {
            self.unsaved
                .borrow_mut()
                .insert(id.to_owned(), read.clone());
        }
        self.native.borrow_mut().insert(id.to_owned(), read);
    }

    /// Ends a discovery with its matches and the links the lookup may save.
    pub(super) fn into_results(self) -> (ExclusionMatches, Vec<ConversationLinks>) {
        let matches = self.guard.met();
        let unsaved = self.unsaved.take();
        let involved = |id, links: &Lineage| [Some(id), links.parent.clone(), links.root.clone()];
        let visible: BTreeSet<String> = unsaved
            .iter()
            .flat_map(|(id, read)| involved(id.clone(), &read.links))
            .flatten()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|id| !self.hidden(id) && matches!(self.lineage(id, None, None), Ok(Some(_))))
            .collect();
        self.remember_native();
        let links = unsaved
            .into_iter()
            .filter(|(id, read)| {
                involved(id.clone(), &read.links)
                    .iter()
                    .flatten()
                    .all(|id| visible.contains(id))
            })
            .map(|(id, read)| {
                let database = native_database(self.root, &id);
                read.links.into_saved(id, database, read.version)
            })
            .collect();
        (matches, links)
    }

    fn lineage(
        &self,
        id: &str,
        summaries: Option<&Arc<PrivateSnapshot>>,
        mut keep: Option<&mut Option<Arc<PrivateSnapshot>>>,
    ) -> std::result::Result<Option<Lineage>, LineageError> {
        if self.guard.exclusions().is_empty() || !valid_id(id) {
            return Ok(Some(Lineage::default()));
        }
        loop {
            let summaries = if summaries.is_some() || self.has_catalog() {
                summaries
            } else {
                if self.snapshot.get().is_none()
                    && let Some(db) = self.summary_database()
                {
                    match snapshot_summaries(self, &db, self.staging) {
                        Ok(snap) => {
                            let _ = self.snapshot.set(snap);
                        }
                        Err(LineageError::Changed) => return Err(LineageError::Changed),
                        Err(LineageError::Diagnostic(diag)) => {
                            self.summary_failure.get_or_init(|| diag);
                            let _ = self.snapshot.set(None);
                        }
                    }
                }
                self.snapshot
                    .get()
                    .and_then(Option::as_ref)
                    .map(|(snapshot, _)| snapshot)
            };
            let reopened = std::cell::Cell::new(false);
            let mut lineage = visible_lineage(
                id,
                |current| {
                    if let Some(saved) = self.lineages.borrow().get(current) {
                        return saved.clone();
                    }
                    if current != id && self.hidden(current) {
                        return Ok(Lineage::default());
                    }
                    if self.catalog_hides(current)
                        && (current != id || !self.guard.without_recording(|| self.hidden(current)))
                    {
                        reopened.set(true);
                        return Ok(Lineage::default());
                    }
                    let result =
                        self.read_lineage(current, summaries.map(Arc::as_ref), keep.take());
                    self.lineages
                        .borrow_mut()
                        .insert(current.to_owned(), result.clone());
                    result
                },
                |ancestor| self.guard.lists_id(AGENT, ancestor),
                || {
                    LineageError::Diagnostic(malformed_metadata(
                        &native_database(self.root, id),
                        "Invalid Antigravity conversation lineage",
                    ))
                },
            )?;
            if reopened.get() {
                if let Some(stale) = self.catalog.borrow_mut().take() {
                    self.evict_catalog_if_matches(&stale.version);
                }
                self.lineages.borrow_mut().clear();
                continue;
            }
            if let Some(lineage) = &mut lineage
                && lineage
                    .parent
                    .as_deref()
                    .is_some_and(|parent| self.hidden_ancestor(id, parent))
            {
                lineage.parent = None;
            }
            return Ok(lineage);
        }
    }

    pub(super) fn omit(
        &self,
        id: &str,
        snapshot: Option<&Arc<PrivateSnapshot>>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<bool> {
        match self.lineage(id, snapshot, None) {
            Ok(lineage) => Ok(lineage.is_none()),
            Err(LineageError::Changed) => Err(changed()),
            Err(LineageError::Diagnostic(diag)) => {
                diagnostics.push(diag);
                Ok(false)
            }
        }
    }

    pub(super) fn check_lineage(
        &self,
        raw: &RawSession,
        deps: &mut Dependencies,
        retain: bool,
    ) -> Result<()> {
        if self.guard.exclusions().is_empty() {
            return Ok(());
        }
        if self.strict {
            self.reuse(&raw.key.id, deps.live)?;
        }
        match self.lineage(
            &raw.key.id,
            raw.snapshot.as_ref(),
            retain.then_some(&mut deps.native_snapshot),
        ) {
            Ok(Some(lineage)) => deps.lineage = Some(lineage),
            Ok(None) => return Err(self.guard.excluded()),
            Err(_)
                if {
                    self.guard.refresh_paths();
                    self.hidden(&raw.key.id) | self.guard.hides_any(&raw.dependencies)
                } =>
            {
                return Err(self.guard.excluded());
            }
            Err(LineageError::Changed) => return Err(changed()),
            Err(LineageError::Diagnostic(diag)) => deps.lineage_failure = Some(diag),
        }
        Ok(())
    }

    pub(super) fn skip(&self, id: &str) -> bool {
        self.wanted
            .is_some_and(|key| key.id != id || key.agent != AGENT)
            || self.hidden(id)
    }

    pub(super) fn lenient(&self) -> bool {
        !self.strict && self.guard.exclusions().is_empty()
    }

    fn listed(&self, id: &str) -> bool {
        self.guard.lists_id(AGENT, id) | self.guard.lists_companion(id)
    }

    fn hidden_source(&self, id: &str, path: &Path) -> bool {
        if self.guard.in_antigravity_store(path) {
            self.hidden(id)
        } else {
            self.listed(id)
        }
    }

    pub(super) fn skip_file(&self, path: &Path) -> bool {
        let id = session_id_from_path(path);
        if self
            .wanted
            .is_some_and(|key| key.id != id || key.agent != AGENT)
        {
            return true;
        }
        self.guard.hides_archive(path) | self.hidden_source(&id, path)
    }

    fn summary_database(&self) -> Option<PathBuf> {
        let db = self.root.join("conversation_summaries.db");
        (!sqlite::hidden_store(&self.guard, &db, self.staging)).then_some(db)
    }

    fn shared(&self) -> Vec<PathBuf> {
        let mut paths = self
            .summary_database()
            .map_or_else(Vec::new, |db| sqlite::dependencies(&db));
        let [history, cache] = workspace_mapping_files(self.root);
        if !self.guard.hides(&history) {
            paths.push(history);
        }
        if !self.guard.hides(&cache) && check_regular_dir(&self.root.join("cache")).is_ok() {
            paths.push(cache);
        }
        paths.retain(|path| usable(path));
        paths
    }

    pub(super) fn check_offset(&self, path: &Path, id: &str) -> Result<()> {
        for root in [Some(self.root), self.archive].into_iter().flatten() {
            if !root.as_os_str().is_empty() && path.starts_with(root) {
                if !valid_id(id) || path.to_str().is_none() {
                    return Err(Error::InvalidArgument(
                        "Invalid Antigravity session id".into(),
                    ));
                }
                let dir = path.parent().ok_or_else(changed)?;
                if !check_directories(root, dir).unwrap_or_default() {
                    return Err(changed());
                }
            }
        }
        Ok(())
    }

    pub(super) fn check_options(&self, options: &super::ParseOptions) -> Result<()> {
        if self.guard.exclusions().is_empty() {
            return Ok(());
        }
        if options
            .guard
            .as_ref()
            .is_some_and(|guard| self.guard.lists(&guard.key))
            | options.seed_session.as_ref().is_some_and(|seed| {
                self.guard.lists(&seed.key)
                    | self.guard.hides(Path::new(&seed.source))
                    | seed.parent.as_ref().is_some_and(|key| self.hidden(&key.id))
            })
        {
            return Err(self.guard.excluded());
        }
        Ok(())
    }

    pub(super) fn checked(&self, raw: &RawSession) -> Result<Dependencies> {
        let id = &raw.key.id;
        let source = Path::new(&raw.source);
        let hidden = self.hidden_source(id, source) | self.guard.hides(source);
        self.guard.check_raw(raw)?;
        if hidden {
            return Err(self.guard.excluded());
        }
        let guarded = !self.lenient();
        if raw.key.agent != AGENT || (guarded && !valid_id(id)) {
            return Err(changed());
        }
        let archived = self.archive.is_some_and(|root| source.starts_with(root));
        if let [path] = raw.dependencies.as_slice()
            && (archived || (!guarded && !source.starts_with(self.root)))
        {
            if self.skip_file(path) {
                return Err(self.guard.excluded());
            }
            if raw.snapshot.is_some() || path != source || session_id_from_path(path) != *id {
                return Err(changed());
            }
            if guarded {
                self.check_offset(path, id)?;
            }
            return Ok(Dependencies::standalone(path));
        }
        if self.root.as_os_str().is_empty() || !check_regular_dir(self.root).unwrap_or_default() {
            return Err(changed());
        }
        let deps = self.local(id);
        let mut expected = deps.local.clone();
        expected.extend(self.shared());
        let database = self.root.join("conversation_summaries.db");
        if expected != raw.dependencies
            || !(self.source(&deps) == Some(source)
                || (self.strict && raw.source == sqlite::source_name(&database, id)))
            || raw.snapshot.as_ref().is_some_and(|s| {
                !expected.contains(&database) || !sqlite::snapshot_matches(s, &database)
            })
            || self.strict != raw.fingerprint.title_mark.is_some()
        {
            return Err(changed());
        }
        Ok(deps)
    }

    pub(super) fn workspace(&self, id: &str) -> Option<PathBuf> {
        if let Some(mappings) = self.mappings.get() {
            return mappings.0.unique(id);
        }
        let (mappings, issues) = Workspaces::load(self.root, Some(self), Some(id));
        self.mapping_issues.get_or_init(|| issues);
        mappings.unique(id)
    }

    fn mapping_issues(&self) -> &[Diagnostic] {
        self.mappings.get().map_or_else(
            || self.mapping_issues.get().map_or(&[][..], Vec::as_slice),
            |mappings| mappings.1.as_slice(),
        )
    }

    fn metadata(
        &self,
        deps: &Dependencies,
        id: &str,
        snapshot: Option<&Arc<PrivateSnapshot>>,
    ) -> Metadata {
        let (annotation, mut ann_diag) = deps
            .annotation
            .as_deref()
            .map_or_else(|| (Annotation::default(), None), read_annotation);
        if self.strict
            && ann_diag.is_some()
            && let Some(path) = deps.annotation.as_deref()
        {
            ann_diag = Some(malformed_metadata(
                path,
                "Antigravity conversation annotation could not be decoded",
            ));
        }
        let database = self.summary_database();
        let (summary, db_diag) = database.as_deref().map_or_else(
            || (Summary::default(), None),
            |db| read_summary(self, db, snapshot, self.staging, id),
        );
        if self.wanted.is_some()
            && !summary.present
            && let Some(failure) = &db_diag
        {
            self.summary_failure.get_or_init(|| failure.clone());
        }
        let missing = !summary.present && db_diag.is_none();
        let mut diagnostics = deps.metadata.diagnostics.clone();
        diagnostics.extend(ann_diag);
        diagnostics.extend(db_diag);
        let recheck = metadata::needs_recheck(&diagnostics);
        if self.strict
            && missing
            && let Some(db) = database.as_deref()
        {
            diagnostics.push(metadata_unavailable(
                db,
                "Antigravity conversation summary is missing or unreadable",
            ));
        }
        let (fallback, mapping_diagnostics) = if summary.cwd.is_none() {
            let fallback = if summary.parent.is_some() {
                summary.fallback.clone()
            } else {
                self.workspace(id)
            };
            let issues = self
                .mapping_issues()
                .iter()
                .filter(|diag| !self.strict || diag.code == "metadata_unavailable")
                .cloned()
                .collect();
            (fallback, issues)
        } else {
            (None, Vec::new())
        };
        Metadata {
            fallback,
            mapping_diagnostics,
            annotation,
            summary,
            diagnostics,
            recheck,
        }
    }

    fn mark(raw: &RawSession, deps: &Dependencies) -> Result<Fingerprint> {
        let metadata = &deps.metadata;
        let mut mark = fingerprint(&deps.local)?;
        let summary = &metadata.summary;
        let title = metadata
            .annotation
            .title
            .as_ref()
            .or(summary.title.as_ref());
        let archived = metadata.annotation.archived.unwrap_or(summary.archived);
        let stable = sqlite::change_fingerprint(&json!([
            raw.source,
            &raw.dependencies[deps.local.len()..],
            title,
            archived,
            summary.cwd,
            summary.parent,
            summary.subagent,
            metadata.fallback,
            metadata.diagnostics,
            metadata.mapping_diagnostics,
            metadata.recheck
        ]))?
        .signature;
        let volatile =
            sqlite::change_fingerprint(&json!([summary.step_count, summary.modified]))?.signature;
        mark.title_mark = Some(format!("{stable}:{volatile}"));
        Ok(mark)
    }

    fn evict_catalog_if_matches(&self, db_version: &Fingerprint) {
        let mut memo = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(saved) = memo.as_mut()
            && saved
                .catalog
                .as_ref()
                .is_some_and(|catalog| catalog.version == *db_version)
        {
            saved.catalog = None;
            if saved.is_empty() {
                *memo = None;
            }
        }
        drop(memo);
    }

    fn catalog_matches_for_id(&self, catalog: &CatalogMemo, id: &str) -> bool {
        if self.guard.exclusions().is_empty() {
            return true;
        }
        self.guard.without_recording(|| {
            if catalog
                .hidden_index
                .binary_search_by(|hidden| hidden.as_str().cmp(id))
                .is_ok()
                && !self.hidden(id)
            {
                return false;
            }
            let mut seen = BTreeSet::new();
            let mut current = Some(id);
            while let Some(key) = current {
                if seen.len() > super::lineage::MAX_LINEAGE || !seen.insert(key) {
                    break;
                }
                let Some(row) = catalog.summaries.get(key) else {
                    break;
                };
                let Some(parent) = row.parent.as_deref() else {
                    break;
                };
                if catalog
                    .hidden_index
                    .binary_search_by(|hidden| hidden.as_str().cmp(parent))
                    .is_ok()
                    && !self.hidden(parent)
                {
                    return false;
                }
                current = Some(parent);
            }
            true
        })
    }

    fn take_valid_catalog(&self, db: &Path, catalog: CatalogMemo, full_check: bool) -> bool {
        let Ok(current) = fingerprint(&sqlite::dependencies(db)) else {
            return false;
        };
        if current != catalog.version {
            self.evict_catalog_if_matches(&catalog.version);
            return false;
        }
        if full_check
            && (catalog.hidden_index.iter().any(|id| !self.skip(id))
                || catalog.summaries.keys().any(|id| self.skip(id)))
        {
            return false;
        }
        self.catalog.replace(Some(catalog));
        true
    }

    fn reuse(&self, id: &str, live: bool) -> Result<()> {
        let Some((has_shared, catalog_hit)) = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|saved| (live && saved.shared.is_some(), saved.catalog.clone()))
        else {
            return Ok(());
        };
        if has_shared {
            self.guard.refresh_paths();
            let version = fingerprint(&self.shared())?;
            let shared_hit = {
                let mut memo = self
                    .memo
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let hit = if let Some(saved) = memo.as_mut() {
                    let hit = match saved.shared.as_ref() {
                        Some(shared) if shared.version == version => {
                            shared.ids.contains(id).then(|| {
                                (
                                    shared.hidden_ancestors.get(id).cloned(),
                                    shared.mappings.clone(),
                                )
                            })
                        }
                        Some(_) => {
                            saved.shared = None;
                            None
                        }
                        None => None,
                    };
                    if saved.is_empty() {
                        *memo = None;
                    }
                    hit
                } else {
                    None
                };
                drop(memo);
                hit
            };
            if let Some((ancestor, mappings)) = shared_hit {
                let reopened = self
                    .guard
                    .without_recording(|| ancestor.is_some_and(|parent| !self.hidden(&parent)));
                if reopened {
                    let mut memo = self
                        .memo
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(saved) = memo.as_mut() {
                        saved.shared = None;
                        if saved.is_empty() {
                            *memo = None;
                        }
                    }
                    drop(memo);
                } else if let Some(mappings) = mappings {
                    self.mappings.get_or_init(|| mappings);
                }
            }
        }
        if !self.has_catalog()
            && let Some(catalog) = catalog_hit
            && let Some(db) = self.summary_database()
        {
            if !has_shared {
                self.guard.refresh_paths();
            }
            if fingerprint(&sqlite::dependencies(&db))? == catalog.version {
                if self.catalog_matches_for_id(&catalog, id) {
                    self.catalog.replace(Some(catalog));
                }
            } else {
                self.evict_catalog_if_matches(&catalog.version);
            }
        }
        Ok(())
    }

    pub(super) fn recheck_before_emit(
        &self,
        raw: &RawSession,
        before: Option<&mut ReadGuard>,
        cwd: Option<&Path>,
    ) -> Result<()> {
        if self.guard.exclusions().is_empty() {
            return Ok(());
        }
        self.guard.refresh_paths();
        self.checked(raw)?;
        if let Some(before) = before
            && before.dependencies_changed(raw)?
        {
            let checked = self.recheck_current(raw, before, WorkspaceCheck::Match(cwd))?;
            before.advance(checked);
        }
        Ok(())
    }

    fn verify_prepared(
        &self,
        raw: &RawSession,
        deps: &Dependencies,
        mut guard: ReadGuard,
        retain: bool,
        live_native: bool,
        current: &Fingerprint,
    ) -> Result<ReadGuard> {
        if retain && !self.guard.exclusions().is_empty() {
            self.guard.refresh_paths();
            self.checked(raw)?;
        }
        if live_native {
            if stable_mark(&raw.fingerprint) != stable_mark(current)
                || annotation_fingerprint(deps)? != guard.annotation
            {
                return Err(changed());
            }
            if fingerprint(&raw.dependencies)? != guard.dependencies {
                // Mid-preflight drift stays `changed()` so callers treat preflight drift uniformly.
                let checked = self
                    .recheck_current(raw, &guard, WorkspaceCheck::Skip)
                    .map_err(|_| changed())?;
                if guard.summary_cwd.is_some() || checked.native == guard.native {
                    guard.advance(checked);
                } else {
                    guard.advanced = true;
                }
            }
            return Ok(guard);
        }
        if guard.drifted_from_discovery || fingerprint(&raw.dependencies)? != guard.dependencies {
            return Err(changed());
        }
        Ok(guard)
    }

    pub(super) fn prepare_read(
        &self,
        raw: &RawSession,
        deps: &mut Dependencies,
        retain: bool,
    ) -> Result<Option<ReadGuard>> {
        if !self.strict && self.guard.exclusions().is_empty() {
            if deps.live {
                deps.metadata = self.metadata(deps, &raw.key.id, raw.snapshot.as_ref());
            }
            return Ok(None);
        }
        let before = fingerprint(&raw.dependencies)?;
        let before_native = if retain {
            deps.native
                .as_deref()
                .map(|database| fingerprint(&sqlite::dependencies(database)))
                .transpose()?
        } else {
            None
        };
        let before_annotation = if retain {
            annotation_fingerprint(deps)?
        } else {
            None
        };
        let before_shared = if retain {
            fingerprint(&self.shared())?
        } else {
            Fingerprint {
                signature: String::new(),
                title_mark: None,
            }
        };
        let before_transcripts = if retain && deps.live {
            transcripts(self.root, &raw.key.id)
                .into_iter()
                .filter(|path| deps.local.iter().any(|local| local == path))
                .map(|path| file_state(&path).map(|state| (path, state)))
                .collect::<Result<Vec<_>>>()?
        } else {
            Vec::new()
        };
        self.check_lineage(raw, deps, retain)?;
        if deps.lineage_failure.is_some() {
            return Ok(None);
        }
        if !self.strict && raw.fingerprint != before {
            return Err(changed());
        }
        if deps.live {
            if self.strict && !self.has_catalog() && self.guard.exclusions().is_empty() {
                self.reuse(&raw.key.id, true)?;
            }
            if !self.guard.exclusions().is_empty() {
                self.guard.refresh_paths();
            }
            if self.strict && self.wanted.is_none() && !self.has_catalog() {
                self.populate_summaries()?;
            }
            let snapshot = raw
                .snapshot
                .as_ref()
                .or_else(|| self.snapshot.get()?.as_ref().map(|(snapshot, _)| snapshot));
            deps.metadata = self.metadata(deps, &raw.key.id, snapshot);
        }
        let live_native =
            retain && self.strict && deps.live && matches!(native_state(deps), Native::Readable(_));
        let current = if self.strict && deps.live {
            Self::mark(raw, deps)?
        } else {
            before.clone()
        };
        let guard = ReadGuard {
            drifted_from_discovery: raw.fingerprint != current,
            dependencies: before,
            native: before_native,
            annotation: before_annotation,
            shared: before_shared,
            lineage: deps.lineage.clone(),
            summary_cwd: deps.metadata.summary.cwd.clone(),
            fallback_cwd: deps.metadata.fallback.clone(),
            transcripts: before_transcripts,
            advanced: false,
        };
        self.verify_prepared(raw, deps, guard, retain, live_native, &current)
            .map(Some)
    }

    fn recheck_native_workspace(
        &self,
        database: &Path,
        retained: Option<&Arc<PrivateSnapshot>>,
        fallback_cwd: Option<&Path>,
        expected: Option<&Path>,
    ) -> Result<()> {
        let snapshot = if let Some(snapshot) = retained {
            self.guard.refresh_paths();
            if sqlite::hidden_store(&self.guard, database, self.staging) {
                return Err(self.guard.excluded());
            }
            Arc::clone(snapshot)
        } else {
            sqlite::guarded_snapshot(database, self.staging, &self.guard)
                .map_err(|err| match err {
                    Error::Excluded(_) => err,
                    _ => changed(),
                })?
                .0
        };
        let connection = sqlite::open(&snapshot).map_err(|_| changed())?;
        let current_workspace =
            native::trajectory(&connection, &[1, 7], native::workspace).map_err(|_| changed())?;
        let effective_cwd = current_workspace.flatten();
        if effective_cwd.as_deref().or(fallback_cwd) != expected {
            return Err(changed());
        }
        Ok(())
    }

    fn excluded_or_changed(&self, raw: &RawSession) -> Error {
        self.guard.refresh_paths();
        if self.hidden(&raw.key.id) | self.guard.hides_any(&raw.dependencies) {
            self.guard.excluded()
        } else {
            changed()
        }
    }

    fn recheck_current(
        &self,
        raw: &RawSession,
        before: &ReadGuard,
        workspace: WorkspaceCheck<'_>,
    ) -> Result<Rechecked> {
        let fresh = Self::new(self.reader, self.ctx, None, None)?;
        let mut deps = fresh.checked(raw)?;
        let checked_deps = fingerprint(&raw.dependencies)?;
        let shared = fresh.shared();
        let checked_shared = fingerprint(&shared)?;
        let checked_native = deps
            .native
            .as_deref()
            .map(|database| fingerprint(&sqlite::dependencies(database)))
            .transpose()?;
        let checked_transcripts = before
            .transcripts
            .iter()
            .map(|(path, _)| file_state(path).map(|state| (path.clone(), state)))
            .collect::<Result<Vec<_>>>()?;
        if annotation_fingerprint(&deps)? != before.annotation {
            return Err(changed());
        }
        for ((_, initial), (_, current)) in before.transcripts.iter().zip(&checked_transcripts) {
            let ok = match (initial, current) {
                (None, None) => true,
                (Some(prev), Some(after)) => {
                    after.dev == prev.dev
                        && after.ino == prev.ino
                        && (after.len > prev.len || after == prev)
                }
                _ => false,
            };
            if !ok {
                return Err(changed());
            }
        }
        let shared_changed = checked_shared != before.shared;
        let summary_snapshot = if shared_changed || !fresh.guard.exclusions().is_empty() {
            if let Some(db) = fresh.summary_database() {
                let snap = snapshot_summaries(&fresh, &db, fresh.staging)
                    .map_err(|_| fresh.excluded_or_changed(raw))?;
                let _ = fresh.snapshot.set(snap);
            }
            fresh
                .snapshot
                .get()
                .and_then(Option::as_ref)
                .map(|(snapshot, _)| snapshot)
        } else {
            None
        };
        let expected_cwd = match workspace {
            WorkspaceCheck::Skip => None,
            WorkspaceCheck::Match(cwd) => Some(cwd),
        };
        let needs_native_cwd = expected_cwd.is_some()
            && before.summary_cwd.is_none()
            && checked_native != before.native;
        if !fresh.guard.exclusions().is_empty() {
            fresh.guard.refresh_paths();
            let keep = needs_native_cwd.then_some(&mut deps.native_snapshot);
            match fresh.lineage(&raw.key.id, summary_snapshot, keep) {
                Ok(Some(ref lineage)) if before.lineage.as_ref() == Some(lineage) => {}
                Ok(Some(_)) => return Err(changed()),
                Ok(None) => return Err(fresh.guard.excluded()),
                Err(_) => return Err(fresh.excluded_or_changed(raw)),
            }
        }
        if shared_changed {
            fresh.guard.refresh_paths();
            deps.metadata = fresh.metadata(&deps, &raw.key.id, summary_snapshot);
            let fresh_mark = Self::mark(raw, &deps)?;
            if stable_mark(&raw.fingerprint) != stable_mark(&fresh_mark) {
                return Err(changed());
            }
        }
        if needs_native_cwd
            && let Some(expected) = expected_cwd
            && let Some(database) = deps.native.as_deref()
        {
            fresh.recheck_native_workspace(
                database,
                deps.native_snapshot.as_ref(),
                before.fallback_cwd.as_deref(),
                expected,
            )?;
        }
        Ok(Rechecked {
            dependencies: checked_deps,
            shared: checked_shared,
            native: checked_native,
            transcripts: checked_transcripts,
        })
    }

    pub(super) fn finish(
        &self,
        raw: &RawSession,
        parsed: ParsedSession,
        before: Option<ReadGuard>,
        native_snapshot: bool,
    ) -> Result<ParsedSession> {
        let Some(before) = before else {
            return Ok(parsed);
        };
        self.guard.refresh_paths();
        let deps = self.checked(raw)?;
        let deps_changed = fingerprint(&raw.dependencies)? != before.dependencies;
        if !native_snapshot {
            if before.drifted_from_discovery || deps_changed {
                return Err(changed());
            }
        } else if deps_changed || before.drifted_from_discovery || before.advanced {
            if !parsed.complete || parsed.recheck {
                return Err(changed());
            }
            if deps_changed {
                self.recheck_current(
                    raw,
                    &before,
                    WorkspaceCheck::Match(parsed.session.cwd.as_deref()),
                )?;
            }
        }
        if !self.strict {
            return Ok(parsed);
        }
        let mut session = parsed.session;
        if deps.live {
            let updated = deps
                .local
                .iter()
                .filter_map(|path| fs::symlink_metadata(path).ok())
                .filter(fs::Metadata::is_file)
                .map(|meta| modified_ms(&meta))
                .max();
            session.source_updated_at = session
                .source_updated_at
                .max(updated)
                .max(session.updated_at);
        }
        Ok(whole_read(
            session,
            parsed.diagnostics,
            parsed.recheck,
            Counts {
                entries: parsed.entries,
                malformed: parsed.malformed,
            },
        ))
    }

    fn has_export(&self, conversation: &Path) -> std::io::Result<bool> {
        let generated = conversation.join(".system_generated");
        let logs = generated.join("logs");
        if self.guard.hides(&logs) {
            return Ok(false);
        }
        for dir in [&generated, &logs] {
            match fs::symlink_metadata(dir) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => return Ok(false),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(err) => return Err(err),
            }
        }
        let mut found = false;
        for entry in fs::read_dir(logs)? {
            let entry = entry?;
            let name = entry.file_name();
            let bytes = name.as_encoded_bytes();
            if bytes.starts_with(b"transcript")
                && bytes.ends_with(b".jsonl")
                && !self.guard.hides(&entry.path())
            {
                found |= entry.file_type()?.is_file();
            }
        }
        Ok(found)
    }

    fn ids(&self, dir: &Path, native: bool, diagnostics: &mut Vec<Diagnostic>) -> BTreeSet<String> {
        let mut ids = BTreeSet::new();
        if self.guard.hides(dir) {
            return ids;
        }
        let message = if native {
            NATIVE_ENUMERATION
        } else {
            STORE_ENUMERATION
        };
        match check_regular_dir(dir) {
            Ok(false) if native || self.strict => return ids,
            Ok(true) => {}
            _ => {
                diagnostics.push(unavailable(dir, message));
                return ids;
            }
        }
        let Ok(entries) = fs::read_dir(dir) else {
            diagnostics.push(unavailable(dir, message));
            return ids;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                diagnostics.push(unavailable(dir, message));
                continue;
            };
            let path = entry.path();
            if native && !matches!(path.extension().and_then(|v| v.to_str()), Some("db" | "pb")) {
                continue;
            }
            let id = if native {
                path.file_stem()
            } else {
                path.file_name()
            }
            .and_then(|s| s.to_str());
            if self.guard.hides(&path) {
                if let Some(id) = id {
                    self.hidden(id);
                }
                continue;
            }
            if self.wanted.is_some_and(|key| id != Some(&key.id)) {
                continue;
            }
            if !native {
                match entry.file_type() {
                    Ok(kind) if kind.is_dir() => {}
                    Ok(_) => continue,
                    Err(_) => {
                        diagnostics.push(unavailable(
                            &path,
                            "Session directory metadata could not be read",
                        ));
                        continue;
                    }
                }
            }
            let Some(id) = id.filter(|id| valid_id(id) || (!native && self.lenient())) else {
                let problem = if native {
                    Some("Antigravity native conversation name is not a valid session id")
                } else {
                    match self.has_export(&path) {
                        Ok(true) => Some(
                            "Antigravity conversation directory name is not a valid session id",
                        ),
                        Ok(false) => None,
                        Err(_) => Some("Antigravity transcript directory could not be read"),
                    }
                };
                diagnostics.extend(problem.map(|message| unavailable(&path, message)));
                continue;
            };
            ids.insert(id.to_owned());
        }
        ids
    }

    fn reuse_catalog(&self, db: &Path) -> bool {
        let cached = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|saved| saved.catalog.clone());
        let Some(catalog) = cached else {
            return false;
        };
        self.take_valid_catalog(db, catalog, true)
    }

    fn read_summary_tables(&self, connection: &rusqlite::Connection) -> Result<SummaryIds> {
        let mut names = BTreeSet::new();
        let mut has_invalid = false;
        for table in ["conversation_summaries", "conversation_parents"] {
            if !metadata::index_columns(connection, table)?.contains("conversation_id") {
                continue;
            }
            let mut statement =
                connection.prepare(&format!("SELECT conversation_id FROM {table}"))?;
            for row in statement.query_map([], |row| row.get::<_, String>(0))? {
                match row {
                    Ok(id) if valid_id(&id) => {
                        names.insert(id);
                    }
                    _ => has_invalid = true,
                }
            }
        }
        let (hidden, visible) = names.into_iter().partition(|id| self.skip(id));
        Ok(SummaryIds {
            hidden,
            visible,
            has_invalid,
        })
    }

    fn ensure_summary_snapshot(&self, db: &Path) -> Result<()> {
        if self.snapshot.get().is_none() {
            match snapshot_summaries(self, db, self.staging) {
                Ok(snap) => {
                    let _ = self.snapshot.set(snap);
                }
                Err(LineageError::Changed) => return Err(changed()),
                Err(LineageError::Diagnostic(diag)) => {
                    self.summary_failure.get_or_init(|| diag);
                    let _ = self.snapshot.set(None);
                }
            }
        }
        Ok(())
    }

    fn record_catalog_failure(&self, version: &Fingerprint) {
        let mut memo = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = memo.as_mut() {
            existing.catalog_failed = Some(version.clone());
        } else {
            *memo = Some(Memo {
                shared: None,
                catalog: None,
                catalog_failed: Some(version.clone()),
                native: BTreeMap::new(),
            });
        }
        drop(memo);
    }

    fn populate_summaries(&self) -> Result<()> {
        if self.summary_failure.get().is_some() {
            return Ok(());
        }
        let Some(db) = self.summary_database() else {
            return Ok(());
        };
        if let Some(failed) = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|saved| saved.catalog_failed.clone())
            && fingerprint(&sqlite::dependencies(&db)).ok().as_ref() == Some(&failed)
        {
            return Ok(());
        }
        self.ensure_summary_snapshot(&db)?;
        let Some((snap, snap_version)) = self.snapshot.get().and_then(Option::as_ref) else {
            return Ok(());
        };
        let Ok(connection) = sqlite::open(snap) else {
            return Ok(());
        };
        let Ok(summary_ids) = self
            .guard
            .without_recording(|| self.read_summary_tables(&connection))
        else {
            return Ok(());
        };
        if summary_ids.has_invalid {
            self.record_catalog_failure(snap_version);
            return Ok(());
        }
        let Ok(ids) = serde_json::to_string(&summary_ids.visible) else {
            return Ok(());
        };
        let Ok((catalog, status)) = metadata::catalog_with_status(&connection, &ids, self.strict)
        else {
            self.record_catalog_failure(snap_version);
            return Ok(());
        };
        if status.any_failed() {
            self.record_catalog_failure(snap_version);
            return Ok(());
        }
        if !self.guard.exclusions().is_empty() {
            self.guard.refresh_paths();
        }
        if self.summary_database().as_deref() != Some(db.as_path()) {
            return Ok(());
        }
        if fingerprint(&sqlite::dependencies(&db)).ok().as_ref() != Some(snap_version) {
            return Ok(());
        }
        let unchanged_visibility = self.guard.without_recording(|| {
            summary_ids.hidden.iter().all(|id| self.skip(id))
                && catalog.keys().all(|id| !self.skip(id))
        });
        if !unchanged_visibility {
            return Ok(());
        }
        let saved_catalog = CatalogMemo {
            version: snap_version.clone(),
            summaries: Arc::new(catalog),
            hidden_index: Arc::new(summary_ids.hidden),
        };
        self.catalog.replace(Some(saved_catalog.clone()));
        let mut memo = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = memo.as_mut() {
            existing.catalog = Some(saved_catalog);
            existing.catalog_failed = None;
        } else {
            *memo = Some(Memo {
                shared: None,
                catalog: Some(saved_catalog),
                catalog_failed: None,
                native: BTreeMap::new(),
            });
        }
        drop(memo);
        Ok(())
    }

    pub(super) fn summary_ids(
        &self,
        snapshot: &PrivateSnapshot,
        version: &Fingerprint,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<()> {
        let connection = sqlite::open(snapshot)?;
        let summary_ids = self.read_summary_tables(&connection)?;
        if summary_ids.has_invalid {
            diagnostics.push(malformed_metadata(
                &self.root.join("conversation_summaries.db"),
                "Antigravity conversation summaries could not be fully decoded",
            ));
            self.parents_failed.set(true);
        }
        let catalog = metadata::catalog(
            &connection,
            &serde_json::to_string(&summary_ids.visible)?,
            self,
        )?;
        self.catalog.replace(Some(CatalogMemo {
            version: version.clone(),
            summaries: Arc::new(catalog),
            hidden_index: Arc::new(summary_ids.hidden),
        }));
        Ok(())
    }

    fn local(&self, id: &str) -> Dependencies {
        let mut deps = Dependencies {
            live: true,
            ..Dependencies::default()
        };
        let diagnostics = &mut deps.metadata.diagnostics;
        let logs = export_logs(self.root, id);
        let mut sibling = None;
        match check_directories(self.root, &logs) {
            Ok(present) => {
                if present {
                    deps.transcript = pick_transcript(&logs, diagnostics);
                }
                let [full, compact] = transcripts(self.root, id);
                if deps.transcript.as_ref() == Some(&compact) {
                    deps.local.push(compact);
                    sibling = Some(full);
                } else {
                    deps.local.push(full);
                    sibling = Some(compact);
                }
            }
            Err(diag) => diagnostics.push(Diagnostic {
                message: "Antigravity transcript directory could not be read".into(),
                ..diag
            }),
        }
        match check_regular_dir(&self.root.join("annotations")) {
            Ok(_) => {
                let path = annotation(self.root, id);
                deps.local.push(path.clone());
                deps.annotation = Some(path);
            }
            Err(diag) => diagnostics.push(diag),
        }
        match check_regular_dir(&self.root.join("conversations")) {
            Ok(present) => {
                let db = native_database(self.root, id);
                deps.local.extend(sqlite::dependencies(&db));
                deps.native = Some(db);
                let pb = legacy(self.root, id);
                if self.strict {
                    deps.local.push(pb.clone());
                }
                if present {
                    match fs::symlink_metadata(&pb) {
                        Ok(meta) if meta.is_file() => deps.legacy = Some(pb),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        _ if self.strict || deps.transcript.is_none() => {
                            diagnostics.push(unavailable(
                                &pb,
                                "Antigravity native conversation is not a regular file",
                            ));
                        }
                        _ => {}
                    }
                }
            }
            Err(diag) => diagnostics.push(diag),
        }
        deps.local.extend(sibling);
        deps.local.retain(|path| usable(path));
        deps
    }

    fn source<'r>(&self, deps: &'r Dependencies) -> Option<&'r Path> {
        let native = match native_state(deps) {
            Native::Readable(path) => Some(path),
            Native::Absent | Native::Unreadable(_) => None,
        };
        if self.strict {
            native
                .or(deps.legacy.as_deref())
                .or(deps.transcript.as_deref())
        } else {
            deps.transcript.as_deref().or(native)
        }
    }

    fn candidate(
        &self,
        id: &str,
        shared: &[PathBuf],
        snapshot: Option<&Arc<PrivateSnapshot>>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<Option<Candidate>> {
        let mut deps = self.local(id);
        let source = self
            .source(&deps)
            .map(|path| path.to_string_lossy().into_owned());
        let mut dependencies = deps.local.clone();
        let annotation_before = annotation_fingerprint(&deps)?;
        if self.strict {
            deps.metadata = self.metadata(&deps, id, snapshot);
        }
        if source.is_none() && !deps.metadata.summary.present {
            if let Native::Unreadable(failure) = native_state(&deps) {
                diagnostics.push(failure.diagnostic);
            }
            diagnostics.extend(
                deps.metadata
                    .diagnostics
                    .into_iter()
                    .filter(|d| d.code == "source_unavailable"),
            );
            if let Some(path) = deps.legacy {
                diagnostics.push(unsupported_transcript(
                    &path,
                    "Antigravity legacy conversation has no readable export",
                ));
            }
            return Ok(None);
        }
        dependencies.extend_from_slice(shared);
        let mut raw = RawSession {
            key: SessionKey {
                agent: AGENT,
                id: id.into(),
            },
            source: source.unwrap_or_else(|| {
                sqlite::source_name(&self.root.join("conversation_summaries.db"), id)
            }),
            dependencies,
            fingerprint: Fingerprint {
                signature: String::new(),
                title_mark: None,
            },
            snapshot: None,
        };
        if self.strict {
            if annotation_fingerprint(&deps)? != annotation_before {
                return Err(changed());
            }
            raw.fingerprint = Self::mark(&raw, &deps)?;
        } else {
            raw.fingerprint = fingerprint(&raw.dependencies)?;
            if !self
                .lookup
                .and_then(|l| l.known(&raw.source))
                .is_some_and(|known| known.key == raw.key && known.fingerprint == raw.fingerprint)
            {
                let db = self.root.join("conversation_summaries.db");
                if shared.contains(&db) {
                    if self.snapshot.get().is_none() {
                        match snapshot_summaries(self, &db, self.staging) {
                            Ok(snap) => {
                                let _ = self.snapshot.set(snap);
                            }
                            Err(LineageError::Changed) => return Err(changed()),
                            Err(LineageError::Diagnostic(diag)) => {
                                diagnostics.push(diag);
                                let _ = self.snapshot.set(None);
                            }
                        }
                    }
                    if let Some((snapshot, version)) = self.snapshot.get().and_then(Option::as_ref)
                    {
                        if fingerprint(&sqlite::dependencies(&db))? == *version {
                            raw.snapshot = Some(Arc::clone(snapshot));
                        } else {
                            raw.fingerprint = fingerprint(&raw.dependencies)?;
                        }
                    }
                }
            }
        }
        Ok(Some(Candidate {
            live: true,
            modified: 0,
            raw,
        }))
    }

    pub(super) fn discover(&mut self) -> Result<Discovery> {
        let mut discovery = Discovery::default();
        let mut live = true;
        if let Some(key) = self.wanted {
            live = !self.skip(&key.id);
            if key.agent != AGENT || (!self.lenient() && !valid_id(&key.id)) || self.listed(&key.id)
            {
                discovery.complete_agents.insert(AGENT);
                return Ok(discovery);
            }
        }
        let mut chosen = BTreeMap::new();
        if live && !self.guard.hides(self.root) {
            if self.root.as_os_str().is_empty() {
                discovery
                    .diagnostics
                    .push(unavailable(self.root, STORE_ENUMERATION));
            } else {
                match check_regular_dir(self.root) {
                    Ok(true) => self.live(&mut discovery, &mut chosen)?,
                    Ok(false) => {}
                    Err(diag) => discovery.diagnostics.push(diag),
                }
            }
        }
        if let Some(archive) = self.archive
            && !self.guard.hides(archive)
        {
            discover_archived(self, archive, &mut chosen, &mut discovery.diagnostics)?;
        }
        discovery.sessions = chosen
            .into_values()
            .map(|candidate| candidate.raw)
            .collect();
        if discovery.diagnostics.is_empty() {
            discovery.complete_agents.insert(AGENT);
        }
        Ok(discovery)
    }

    fn load_index(
        &self,
        before: Option<&Fingerprint>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<()> {
        let Some(db) = self.summary_database() else {
            return Ok(());
        };
        if self.wanted.is_none() && before.is_some() && self.reuse_catalog(&db) {
            return Ok(());
        }
        match snapshot_summaries(self, &db, self.staging) {
            Ok(Some((snap, version))) => {
                if self.wanted.is_none() && self.summary_ids(&snap, &version, diagnostics).is_err()
                {
                    let failure = malformed_metadata(
                        &db,
                        "Antigravity conversation summaries could not be fully decoded",
                    );
                    self.summary_failure.get_or_init(|| failure.clone());
                    diagnostics.push(failure);
                }
                self.snapshot.get_or_init(|| Some((snap, version)));
            }
            Ok(None) if self.strict => diagnostics.push(metadata_unavailable(
                &db,
                "Antigravity conversation summary database is unavailable",
            )),
            Ok(None) => {}
            Err(LineageError::Changed) => return Err(changed()),
            Err(LineageError::Diagnostic(diag)) => {
                self.summary_failure.get_or_init(|| diag.clone());
                diagnostics.push(diag);
            }
        }
        Ok(())
    }

    fn live(
        &mut self,
        discovery: &mut Discovery,
        chosen: &mut BTreeMap<String, Candidate>,
    ) -> Result<()> {
        let diagnostics = &mut discovery.diagnostics;
        let mut ids = match self.wanted {
            Some(key) if valid_id(&key.id) => BTreeSet::from([key.id.clone()]),
            Some(_) => self.ids(&self.root.join("brain"), false, diagnostics),
            None => {
                let mut ids = self.ids(&self.root.join("brain"), false, diagnostics);
                ids.extend(self.ids(&self.root.join("conversations"), true, diagnostics));
                ids
            }
        };
        self.guard.refresh_paths();
        let shared = self.shared();
        let db = self.root.join("conversation_summaries.db");
        let before = if self.strict || !self.guard.exclusions().is_empty() {
            let before = fingerprint(&shared).map_err(|_| changed())?;
            self.load_index(Some(&before), diagnostics)?;
            Some(before)
        } else {
            None
        };
        let snapshot = self
            .snapshot
            .get()
            .and_then(Option::as_ref)
            .map(|(snap, _)| snap);
        if self.strict && self.wanted.is_none() {
            if let Some(catalog) = self.summaries() {
                ids.extend(
                    catalog
                        .iter()
                        .filter(|(_, row)| row.present)
                        .map(|(id, _)| id.clone()),
                );
            }
            self.mappings
                .get_or_init(|| Arc::new(Workspaces::load(self.root, Some(self), None)));
        }
        ids.retain(|id| !self.skip(id));
        for id in &ids {
            if self.omit(id, snapshot, diagnostics)? {
                continue;
            }
            match self.candidate(id, &shared, snapshot, diagnostics) {
                Ok(Some(candidate)) => {
                    chosen.insert(id.clone(), candidate);
                }
                Ok(None) => {}
                Err(err @ (Error::InvalidArgument(_) | Error::Excluded(_))) => return Err(err),
                Err(_) => diagnostics.push(unavailable(
                    &native_database(self.root, id),
                    SESSION_METADATA,
                )),
            }
        }
        if let Some(failure) = self.summary_failure.get()
            && !diagnostics.contains(failure)
        {
            diagnostics.push(failure.clone());
        }
        if self.supplement_failed.get() {
            discovery.advisories.push(malformed_metadata(
                &db,
                "Antigravity supplemental summary metadata could not be fully decoded",
            ));
        }
        if let Some(before) = before {
            discovery
                .advisories
                .extend(self.mapping_issues().iter().cloned());
            self.finish_live(&shared, before, ids, chosen)?;
        }
        Ok(())
    }

    fn reset_shared(&mut self) {
        self.guard.refresh_paths();
        self.catalog.borrow_mut().take();
        self.supplement_failed.set(false);
        self.parents_failed.set(false);
        self.summary_failure.take();
        self.hidden_ancestors.get_mut().clear();
        self.lineages.get_mut().clear();
        self.mappings.take();
        self.mapping_issues.take();
        self.snapshot.take();
    }

    fn remember_native(&self) {
        let native = self.native.take();
        if native.is_empty() {
            return;
        }
        let mut memo = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = memo.as_mut() {
            existing.native.extend(native);
        } else {
            *memo = Some(Memo {
                shared: None,
                catalog: None,
                catalog_failed: None,
                native,
            });
        }
    }

    fn finish_live(
        &mut self,
        shared: &[PathBuf],
        before: Fingerprint,
        ids: BTreeSet<String>,
        chosen: &BTreeMap<String, Candidate>,
    ) -> Result<()> {
        self.guard.refresh_paths();
        if self.shared() != shared {
            return Err(changed());
        }
        if fingerprint(shared)? == before {
            let complete_index = !self.supplement_failed.get()
                && !self.parents_failed.get()
                && self.summary_failure.get().is_none();
            if self.wanted.is_none() {
                let catalog = complete_index
                    .then(|| self.catalog.borrow().clone())
                    .flatten();
                let memo = Memo {
                    shared: Some(SharedMemo {
                        version: before,
                        ids,
                        hidden_ancestors: self.hidden_ancestors.take(),
                        mappings: self.mappings.get().cloned(),
                    }),
                    catalog,
                    catalog_failed: None,
                    native: self.native.take(),
                };
                *self
                    .memo
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(memo);
            } else {
                self.remember_native();
            }
            return Ok(());
        }
        self.remember_native();
        self.reset_shared();
        let mut check_diags = Vec::new();
        self.load_index(None, &mut check_diags)?;
        if !check_diags.is_empty() || self.summary_failure.get().is_some() {
            return Err(changed());
        }
        let fresh_snapshot = self
            .snapshot
            .get()
            .and_then(Option::as_ref)
            .map(|(snap, _)| Arc::clone(snap));
        self.guard.refresh_paths();
        for (id, candidate) in chosen {
            if !self.guard.exclusions().is_empty()
                && (self.hidden(id)
                    || self.omit(id, fresh_snapshot.as_ref(), &mut check_diags)?
                    || !check_diags.is_empty())
            {
                return Err(changed());
            }
            if self.strict {
                let mut fresh_deps = self.local(id);
                if candidate.raw.dependencies.strip_suffix(shared)
                    != Some(fresh_deps.local.as_slice())
                {
                    return Err(changed());
                }
                fresh_deps.metadata = self.metadata(&fresh_deps, id, fresh_snapshot.as_ref());
                let fresh_mark = Self::mark(&candidate.raw, &fresh_deps)?;
                if stable_mark(&candidate.raw.fingerprint) != stable_mark(&fresh_mark) {
                    return Err(changed());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_settled_two_seconds_after_the_last_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("written");
        let written = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        fs::File::create(&path)
            .unwrap()
            .set_modified(written)
            .unwrap();
        let paths = [path, dir.path().join("missing")];
        let after = |millis| settled(&paths, written + Duration::from_millis(millis));
        assert!(after(2000));
        assert!(!after(1999));
        assert!(!settled(&paths, written - Duration::from_secs(60)));
    }
}
