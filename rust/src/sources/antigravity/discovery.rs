use super::{
    Agent, Annotation, Antigravity, Arc, BTreeMap, BTreeSet, Candidate, Counts, Dependencies,
    Diagnostic, Discovery, DiscoveryContext, DiscoveryLookup, Error, Fingerprint, Guard, Lineage,
    Metadata, NATIVE_ENUMERATION, Native, ParsedSession, Path, PathBuf, PrivateSnapshot,
    RawSession, Result, SESSION_METADATA, STORE_ENUMERATION, SessionKey, Summary,
    check_regular_dir, discover_archived, export_logs, fingerprint, fs, malformed_metadata,
    metadata, modified_ms, native_database, native_state, pick_transcript, read_annotation,
    read_summary, session_id_from_path, snapshot_summaries, sqlite, unavailable,
    unsupported_transcript, valid_id, visible_lineage, whole_read, workspace_mapping_files,
};
use metadata::{Workspaces, metadata_unavailable};
use serde_json::json;
use std::{
    cell::{Cell, OnceCell, RefCell},
    path::Component,
    sync::Mutex,
};
type Mappings = (Workspaces, Vec<Diagnostic>);

#[derive(Clone)]
struct NativeLineage {
    version: Fingerprint,
    links: Lineage,
}

pub(super) struct Memo {
    version: Fingerprint,
    ids: BTreeSet<String>,
    hidden_ancestors: BTreeMap<String, String>,
    summaries: Option<Arc<metadata::Catalog>>,
    hidden_index: Option<Arc<Vec<String>>>,
    mappings: Option<Arc<Mappings>>,
    native: BTreeMap<String, NativeLineage>,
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

pub(crate) fn local_paths(root: &Path, id: &str) -> Vec<PathBuf> {
    let mut paths = sqlite::dependencies(&native_database(root, id));
    paths.extend([annotation(root, id), legacy(root, id)]);
    paths.extend(transcripts(root, id));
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

fn changed() -> Error {
    Error::InvalidArgument("Antigravity source changed after discovery".into())
}

pub(super) struct Policy<'a> {
    pub(super) root: &'a Path,
    pub(super) guard: Guard<'a>,
    pub(super) strict: bool,
    staging: Option<&'a Path>,
    archive: Option<&'a Path>,
    wanted: Option<&'a SessionKey>,
    pub(super) summaries: OnceCell<Arc<metadata::Catalog>>,
    hidden_index: OnceCell<Arc<Vec<String>>>,
    pub(super) queried: RefCell<metadata::Catalog>,
    pub(super) supplement_failed: Cell<bool>,
    pub(super) parents_failed: Cell<bool>,
    pub(super) summary_failure: OnceCell<Diagnostic>,
    hidden_ancestors: RefCell<BTreeMap<String, String>>,
    lineages: RefCell<BTreeMap<String, std::result::Result<Lineage, Diagnostic>>>,
    native: RefCell<BTreeMap<String, NativeLineage>>,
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
    ) -> Result<Self> {
        if ctx.indexing && ctx.roots != reader.bound.roots {
            return Err(changed());
        }
        Ok(Self {
            root: &ctx.roots.antigravity_data,
            guard: Guard::for_discovery(&reader.bound, ctx)?,
            strict: ctx.indexing,
            staging: reader.staging.as_deref(),
            archive: ctx.roots.archive.as_deref(),
            wanted,
            summaries: OnceCell::new(),
            hidden_index: OnceCell::new(),
            queried: RefCell::default(),
            supplement_failed: Cell::new(false),
            parents_failed: Cell::new(false),
            summary_failure: OnceCell::new(),
            hidden_ancestors: RefCell::default(),
            lineages: RefCell::default(),
            native: RefCell::default(),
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
            | self
                .guard
                .hides(self.staging.unwrap_or(&std::env::temp_dir()))
    }

    pub(super) fn hidden_ancestor(&self, id: &str, ancestor: &str) -> bool {
        let hidden = self.hidden(ancestor);
        if hidden && self.strict && self.wanted.is_none() && self.summaries.get().is_some() {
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
    ) -> std::result::Result<Lineage, Diagnostic> {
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
            metadata_unavailable(
                &database,
                "Antigravity trajectory metadata could not be read",
            )
        };
        if sqlite::regular(&database)
            .map_err(|_| unreadable())?
            .is_none()
        {
            return Ok(indexed);
        }
        if keep.is_none()
            && let Some(saved) = self.cached_lineage(id, &database)
        {
            let links = saved.links.clone();
            self.native.borrow_mut().insert(id.to_owned(), saved);
            return Ok(links.with_index(indexed.parent));
        }
        let (snapshot, version) = sqlite::guarded_snapshot(&database, self.staging, &self.guard)
            .map_err(|_| unreadable())?;
        let connection = sqlite::open(&snapshot).map_err(|_| unreadable())?;
        let lineage = Lineage::read(&connection, id).map_err(|_| {
            malformed_metadata(
                &database,
                "Antigravity trajectory metadata could not be decoded",
            )
        })?;
        if let Some(keep) = keep {
            *keep = Some(snapshot);
        } else {
            self.native.borrow_mut().insert(
                id.to_owned(),
                NativeLineage {
                    version,
                    links: lineage.clone(),
                },
            );
        }
        Ok(lineage.with_index(indexed.parent))
    }

    fn cached_lineage(&self, id: &str, database: &Path) -> Option<NativeLineage> {
        let saved = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()?
            .native
            .get(id)
            .cloned()?;
        (fingerprint(&sqlite::dependencies(database)).ok()? == saved.version).then_some(saved)
    }

    fn lineage(
        &self,
        id: &str,
        summaries: Option<&Arc<PrivateSnapshot>>,
        mut keep: Option<&mut Option<Arc<PrivateSnapshot>>>,
    ) -> std::result::Result<Option<Lineage>, Diagnostic> {
        if self.guard.exclusions().is_empty() || !valid_id(id) {
            return Ok(Some(Lineage::default()));
        }
        let summaries = if summaries.is_some() || self.summaries.get().is_some() {
            summaries
        } else {
            self.snapshot
                .get_or_init(|| {
                    let db = self.summary_database()?;
                    snapshot_summaries(self, &db, self.staging).unwrap_or_else(|diag| {
                        self.summary_failure.get_or_init(|| diag);
                        None
                    })
                })
                .as_ref()
                .map(|(snapshot, _)| snapshot)
        };
        let mut lineage = visible_lineage(
            id,
            |current| {
                if let Some(saved) = self.lineages.borrow().get(current) {
                    return saved.clone();
                }
                if current != id && self.hidden(current) {
                    return Ok(Lineage::default());
                }
                let result = self.read_lineage(current, summaries.map(Arc::as_ref), keep.take());
                self.lineages
                    .borrow_mut()
                    .insert(current.to_owned(), result.clone());
                result
            },
            |ancestor| self.guard.lists_id(AGENT, ancestor),
            || {
                malformed_metadata(
                    &native_database(self.root, id),
                    "Invalid Antigravity conversation lineage",
                )
            },
        )?;
        if let Some(lineage) = &mut lineage
            && lineage
                .parent
                .as_deref()
                .is_some_and(|parent| self.hidden_ancestor(id, parent))
        {
            lineage.parent = None;
        }
        Ok(lineage)
    }

    pub(super) fn omit(
        &self,
        id: &str,
        snapshot: Option<&Arc<PrivateSnapshot>>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> bool {
        match self.lineage(id, snapshot, None) {
            Ok(lineage) => lineage.is_none(),
            Err(diag) => {
                diagnostics.push(diag);
                false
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
        if self.strict && deps.live {
            self.reuse(&raw.key.id)?;
        }
        match self.lineage(
            &raw.key.id,
            raw.snapshot.as_ref(),
            retain.then_some(&mut deps.native_snapshot),
        ) {
            Ok(Some(lineage)) => deps.lineage = Some(lineage),
            Ok(None) => return Err(self.guard.excluded()),
            Err(_) if self.hidden(&raw.key.id) => return Err(self.guard.excluded()),
            Err(diag) => deps.lineage_failure = Some(diag),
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
        self.guard.hides_archive(path)
            | (self
                .wanted
                .is_some_and(|key| key.id != id || key.agent != AGENT)
                || self.hidden_source(&id, path))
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
        mark.title_mark = Some(
            sqlite::change_fingerprint(&json!([
                raw.source,
                &raw.dependencies[deps.local.len()..],
                title,
                archived,
                summary.cwd,
                summary.parent,
                summary.subagent,
                summary.step_count,
                summary.modified,
                metadata.fallback,
                metadata.diagnostics,
                metadata.mapping_diagnostics,
                metadata.recheck
            ]))?
            .signature,
        );
        Ok(mark)
    }

    fn reuse(&self, id: &str) -> Result<()> {
        let version = fingerprint(&self.shared())?;
        let mut memo = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(saved) = memo.as_ref() else {
            return Ok(());
        };
        if saved.version != version {
            *memo = None;
            return Ok(());
        }
        if !saved.ids.contains(id) {
            return Ok(());
        }
        let ancestor = saved.hidden_ancestors.get(id).cloned();
        let hidden = saved.hidden_index.clone();
        let summaries = saved.summaries.clone();
        let mappings = saved.mappings.clone();
        drop(memo);
        if ancestor.is_some_and(|id| !self.hidden(&id))
            || hidden.is_some_and(|names| names.iter().any(|id| !self.skip(id)))
        {
            return Ok(());
        }
        if let Some(summaries) = summaries {
            self.summaries.get_or_init(|| summaries);
        }
        if let Some(mappings) = mappings {
            self.mappings.get_or_init(|| mappings);
        }
        Ok(())
    }

    pub(super) fn prepare_read(
        &self,
        raw: &RawSession,
        deps: &mut Dependencies,
        retain: bool,
    ) -> Result<Option<Fingerprint>> {
        if !self.strict && self.guard.exclusions().is_empty() {
            if deps.live {
                deps.metadata = self.metadata(deps, &raw.key.id, raw.snapshot.as_ref());
            }
            return Ok(None);
        }
        let before = fingerprint(&raw.dependencies)?;
        self.check_lineage(raw, deps, retain)?;
        if deps.lineage_failure.is_some() {
            return Ok(None);
        }
        if !self.strict && raw.fingerprint != before {
            return Err(changed());
        }
        if deps.live {
            if self.strict && self.summaries.get().is_none() {
                self.reuse(&raw.key.id)?;
            }
            let snapshot = raw
                .snapshot
                .as_ref()
                .or_else(|| self.snapshot.get()?.as_ref().map(|(snapshot, _)| snapshot));
            deps.metadata = self.metadata(deps, &raw.key.id, snapshot);
        }
        let current = if self.strict && deps.live {
            Self::mark(raw, deps)?
        } else {
            before.clone()
        };
        if raw.fingerprint != current || fingerprint(&raw.dependencies)? != before {
            return Err(changed());
        }
        Ok(Some(before))
    }

    pub(super) fn finish(
        &self,
        raw: &RawSession,
        parsed: ParsedSession,
        before: Option<Fingerprint>,
    ) -> Result<ParsedSession> {
        let Some(before) = before else {
            return Ok(parsed);
        };
        self.guard.refresh_paths();
        let deps = self.checked(raw)?;
        if fingerprint(&raw.dependencies)? != before {
            return Err(changed());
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

    fn reuse_catalog(&self, version: &Fingerprint) -> bool {
        let memo = self
            .memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(saved) = memo.as_ref().filter(|saved| saved.version == *version) else {
            return false;
        };
        let (Some(hidden), Some(catalog)) = (&saved.hidden_index, &saved.summaries) else {
            return false;
        };
        let hidden = Arc::clone(hidden);
        let catalog = Arc::clone(catalog);
        drop(memo);
        if hidden.iter().any(|id| !self.skip(id)) || catalog.keys().any(|id| self.skip(id)) {
            return false;
        }
        self.hidden_index.get_or_init(|| hidden);
        self.summaries.get_or_init(|| catalog);
        true
    }

    fn summary_ids(
        &self,
        snapshot: &PrivateSnapshot,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<()> {
        let connection = sqlite::open(snapshot)?;
        let mut names = BTreeSet::new();
        let mut invalid = false;
        for table in ["conversation_summaries", "conversation_parents"] {
            if !metadata::index_columns(&connection, table)?.contains("conversation_id") {
                continue;
            }
            let mut statement =
                connection.prepare(&format!("SELECT conversation_id FROM {table}"))?;
            for row in statement.query_map([], |row| row.get::<_, String>(0))? {
                match row {
                    Ok(id) if valid_id(&id) => {
                        names.insert(id);
                    }
                    _ => invalid = true,
                }
            }
        }
        if invalid {
            diagnostics.push(malformed_metadata(
                &self.root.join("conversation_summaries.db"),
                "Antigravity conversation summaries could not be fully decoded",
            ));
            self.parents_failed.set(true);
        }
        let (hidden, visible): (Vec<_>, Vec<_>) = names.into_iter().partition(|id| self.skip(id));
        let catalog = metadata::catalog(&connection, &serde_json::to_string(&visible)?, self)?;
        self.hidden_index.get_or_init(|| Arc::new(hidden));
        self.summaries.get_or_init(|| Arc::new(catalog));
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
        lookup: Option<&dyn DiscoveryLookup>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<Option<Candidate>> {
        let mut deps = self.local(id);
        let source = self
            .source(&deps)
            .map(|path| path.to_string_lossy().into_owned());
        let mut dependencies = deps.local.clone();
        let fp = fingerprint(&dependencies)?;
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
            fingerprint: fp,
            snapshot: None,
        };
        if self.strict {
            let mark = Self::mark(&raw, &deps)?;
            if mark.signature != raw.fingerprint.signature {
                return Err(changed());
            }
            raw.fingerprint = mark;
        } else {
            raw.fingerprint = fingerprint(&raw.dependencies)?;
            if !lookup
                .and_then(|l| l.known(&raw.source))
                .is_some_and(|known| known.key == raw.key && known.fingerprint == raw.fingerprint)
            {
                let db = self.root.join("conversation_summaries.db");
                if shared.contains(&db)
                    && let Some((snapshot, version)) = self.snapshot.get_or_init(|| {
                        snapshot_summaries(self, &db, self.staging).unwrap_or_else(|diag| {
                            diagnostics.push(diag);
                            None
                        })
                    })
                {
                    if fingerprint(&sqlite::dependencies(&db))? == *version {
                        raw.snapshot = Some(Arc::clone(snapshot));
                    } else {
                        raw.fingerprint = fingerprint(&raw.dependencies)?;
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

    pub(super) fn discover(&self, lookup: Option<&dyn DiscoveryLookup>) -> Result<Discovery> {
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
            if self.root.as_os_str().is_empty() || !check_regular_dir(self.root).unwrap_or_default()
            {
                if self.strict {
                    discovery.diagnostics.push(unavailable(
                        self.root,
                        "Antigravity store is missing or unreadable",
                    ));
                } else if self.root.as_os_str().is_empty() {
                    discovery
                        .diagnostics
                        .push(unavailable(self.root, STORE_ENUMERATION));
                } else {
                    discovery
                        .diagnostics
                        .push(unavailable(&self.root.join("brain"), STORE_ENUMERATION));
                }
            } else {
                self.live(lookup, &mut discovery, &mut chosen)?;
            }
        }
        if let Some(archive) = self.archive
            && !self.guard.hides(archive)
        {
            discover_archived(
                self,
                archive,
                lookup,
                &mut chosen,
                &mut discovery.diagnostics,
            );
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

    fn load_index(&self, before: Option<&Fingerprint>, diagnostics: &mut Vec<Diagnostic>) {
        if self.wanted.is_none()
            && !self.guard.exclusions().is_empty()
            && before.is_some_and(|version| self.reuse_catalog(version))
        {
            return;
        }
        let Some(db) = self.summary_database() else {
            return;
        };
        match snapshot_summaries(self, &db, self.staging) {
            Ok(Some((snap, version))) => {
                if self.wanted.is_none() && self.summary_ids(&snap, diagnostics).is_err() {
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
            Err(diag) => {
                self.summary_failure.get_or_init(|| diag.clone());
                diagnostics.push(diag);
            }
        }
    }

    fn live(
        &self,
        lookup: Option<&dyn DiscoveryLookup>,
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
        let shared = self.shared();
        let db = self.root.join("conversation_summaries.db");
        let before = if self.strict || !self.guard.exclusions().is_empty() {
            let before = fingerprint(&shared).ok();
            self.load_index(before.as_ref(), diagnostics);
            before
        } else {
            None
        };
        let snapshot = self
            .snapshot
            .get()
            .and_then(Option::as_ref)
            .map(|(snap, _)| snap);
        if self.strict && self.wanted.is_none() {
            if let Some(catalog) = self.summaries.get() {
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
            if self.omit(id, snapshot, diagnostics) {
                continue;
            }
            match self.candidate(id, &shared, snapshot, lookup, diagnostics) {
                Ok(Some(candidate)) => {
                    chosen.insert(id.clone(), candidate);
                }
                Ok(None) => {}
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
            if fingerprint(&shared)? != before {
                return Err(changed());
            }
            if self.wanted.is_none() {
                let complete_index = !self.supplement_failed.get() && !self.parents_failed.get();
                let memo = Memo {
                    version: before,
                    ids,
                    hidden_ancestors: self.hidden_ancestors.take(),
                    summaries: self.summaries.get().filter(|_| complete_index).cloned(),
                    hidden_index: self.hidden_index.get().filter(|_| complete_index).cloned(),
                    mappings: self.mappings.get().cloned(),
                    native: self.native.take(),
                };
                *self
                    .memo
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(memo);
            }
        }
        Ok(())
    }
}
