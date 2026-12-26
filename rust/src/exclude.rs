use crate::{
    Agent, DiscoveryContext, Error, Result, Roots, SessionKey,
    sources::{RawSession, antigravity, cursor, sqlite, valid_id},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path, PathBuf},
};

const VERSION: u32 = 1;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Stored")]
pub struct Exclusions {
    sessions: BTreeSet<SessionKey>,
    paths: BTreeSet<PathBuf>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    aliases: BTreeSet<(PathBuf, PathBuf)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    sessions: BTreeSet<SessionKey>,
    paths: BTreeSet<PathBuf>,
    #[serde(default)]
    aliases: BTreeSet<(PathBuf, PathBuf)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    version: u32,
    sessions: Vec<String>,
    paths: Vec<PathBuf>,
}

fn devin_parent(key: &SessionKey) -> Option<SessionKey> {
    let (parent, _) = key
        .id
        .split_once('/')
        .filter(|_| key.agent == Agent::Devin)?;
    Some(SessionKey {
        agent: key.agent,
        id: parent.into(),
    })
}

fn check_id(key: &SessionKey) -> Result<()> {
    let valid = match key.id.split_once('/') {
        Some((parent, agent)) => key.agent == Agent::Devin && valid_id(parent) && valid_id(agent),
        None => valid_id(&key.id),
    };
    if !valid {
        return Err(Error::InvalidArgument("invalid session reference".into()));
    }
    Ok(())
}

fn check_path(path: &Path) -> Result<()> {
    if path.is_absolute() {
        return Ok(());
    }
    Err(Error::InvalidArgument(format!(
        "path is not absolute: {}",
        path.display()
    )))
}

impl TryFrom<Stored> for Exclusions {
    type Error = Error;

    fn try_from(
        Stored {
            sessions,
            paths,
            aliases,
        }: Stored,
    ) -> Result<Self> {
        sessions.iter().try_for_each(check_id)?;
        for path in paths.iter().chain(aliases.iter().map(|(_, alias)| alias)) {
            check_path(path)?;
            if path.components().any(|part| part == Component::ParentDir) {
                return Err(Error::InvalidArgument(
                    "invalid stored exclusion path".into(),
                ));
            }
        }
        if aliases.iter().any(|(target, _)| !paths.contains(target)) {
            return Err(Error::InvalidArgument("unknown exclusion target".into()));
        }
        Ok(Self {
            sessions,
            paths,
            aliases,
        })
    }
}

impl Exclusions {
    pub(crate) const fn empty() -> Self {
        Self {
            sessions: BTreeSet::new(),
            paths: BTreeSet::new(),
            aliases: BTreeSet::new(),
        }
    }

    pub fn matcher(&self, roots: &Roots, cwd: &Path) -> ExclusionMatcher<'_> {
        ExclusionMatcher::new(self, roots, cwd)
    }

    #[must_use]
    pub fn matching(
        &self,
        roots: &Roots,
        cwd: &Path,
        key: &SessionKey,
        dependencies: &[PathBuf],
    ) -> Self {
        self.matcher(roots, cwd).matching(key, dependencies)
    }

    pub fn new(
        sessions: BTreeSet<SessionKey>,
        paths: impl IntoIterator<Item = PathBuf>,
    ) -> Result<Self> {
        sessions.iter().try_for_each(check_id)?;
        let mut list = Self {
            sessions,
            ..Self::empty()
        };
        for path in paths {
            check_path(&path)?;
            let target = source_identity(&path)?;
            if target != path && !path.components().any(|part| part == Component::ParentDir) {
                list.aliases.insert((target.clone(), path));
            }
            list.paths.insert(target);
        }
        Ok(list)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let invalid = Error::InvalidArgument;
        // serde also reads a struct from an array, which the format does not allow.
        if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
            return Err(invalid("not a JSON object".into()));
        }
        let list: List = serde_json::from_slice(bytes).map_err(|e| {
            invalid(format!(
                "invalid exclusion list at line {} column {}",
                e.line(),
                e.column()
            ))
        })?;
        if list.version != VERSION {
            return Err(invalid(format!("unsupported version {}", list.version)));
        }
        let sessions = list
            .sessions
            .iter()
            .map(|session| {
                session
                    .parse()
                    .map_err(|_| invalid("invalid session reference".into()))
            })
            .collect::<Result<_>>()?;
        Self::new(sessions, list.paths)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).map_err(|source| Error::Io {
            path: path.into(),
            source,
        })?;
        Self::parse(&bytes)
    }

    #[must_use]
    pub fn union(mut self, other: Self) -> Self {
        self.sessions.extend(other.sessions);
        self.paths.extend(other.paths);
        self.aliases.extend(other.aliases);
        self
    }

    /// Entries in this list that are absent from `other`.
    #[must_use]
    pub fn without(&self, other: &Self) -> Self {
        Self {
            sessions: &self.sessions - &other.sessions,
            paths: &self.paths - &other.paths,
            aliases: self
                .aliases
                .iter()
                .filter(|(target, _)| !other.paths.contains(target))
                .cloned()
                .collect(),
        }
    }

    pub fn covers(&self, other: &Self) -> bool {
        self.sessions.is_superset(&other.sessions) && self.paths.is_superset(&other.paths)
    }

    /// Whether a stored diagnostic mentions a listed ID or path.
    pub fn mentioned_in(&self, text: &str) -> bool {
        self.sessions.iter().any(|key| text.contains(&key.id))
            || self
                .paths
                .iter()
                .chain(self.aliases.iter().map(|(_, alias)| alias))
                .any(|path| text.contains(&*path.to_string_lossy()))
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty() && self.paths.is_empty()
    }

    pub(crate) fn has_session_ids(&self) -> bool {
        !self.sessions.is_empty()
    }

    /// Whether the list names this session, or the Devin session whose rows hold it.
    pub fn lists(&self, key: &SessionKey) -> bool {
        self.sessions.contains(key)
            || devin_parent(key).is_some_and(|parent| self.sessions.contains(&parent))
    }

    fn extend(&mut self, other: &Self) {
        self.sessions.extend(other.sessions.iter().cloned());
        self.paths.extend(other.paths.iter().cloned());
        self.aliases.extend(other.aliases.iter().cloned());
    }

    pub fn entries(&self) -> Vec<String> {
        self.sessions
            .iter()
            .map(SessionKey::reference)
            .chain(self.paths.iter().map(|path| path.display().to_string()))
            .collect()
    }
}

pub(crate) fn source_identity(path: &Path) -> Result<PathBuf> {
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::CurDir => {}
            component => {
                resolved.push(component);
                match fs::canonicalize(&resolved) {
                    Ok(path) => resolved = path,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::NotFound
                            || matches!(
                                e.kind(),
                                std::io::ErrorKind::PermissionDenied
                                    | std::io::ErrorKind::NotADirectory
                            ) => {}
                    Err(source) => {
                        return Err(Error::Io {
                            path: resolved,
                            source,
                        });
                    }
                }
            }
        }
    }
    Ok(resolved)
}

/// Codex replaces an idle `<name>.jsonl` with `<name>.jsonl.zst` and back.
fn twin(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let twin = name.strip_suffix(".jsonl.zst").map_or_else(
        || {
            name.strip_suffix(".jsonl")
                .map(|stem| format!("{stem}.jsonl.zst"))
        },
        |stem| Some(format!("{stem}.jsonl")),
    )?;
    Some(path.with_file_name(twin))
}

/// A reusable view of an exclusion list for checking cached session dependencies.
/// Create a new matcher when store roots or directory symlinks change.
pub struct ExclusionMatcher<'a> {
    exclusions: &'a Exclusions,
    aliases: BTreeMap<&'a Path, Vec<&'a Path>>,
    antigravity: Option<Store>,
    archive: Option<Store>,
    cwd: PathBuf,
    roots: BTreeSet<PathBuf>,
    chats: PathBuf,
    folders: RefCell<BTreeMap<PathBuf, PathBuf>>,
}

struct Store {
    path: PathBuf,
    resolved: PathBuf,
}

impl Store {
    fn new(root: &Path, cwd: &Path) -> Option<Self> {
        if root.as_os_str().is_empty() {
            return None;
        }
        let path = cwd.join(root);
        Some(Self {
            resolved: resolved(&path),
            path,
        })
    }
}

fn resolved(path: &Path) -> PathBuf {
    source_identity(path).unwrap_or_else(|_| path.to_owned())
}

impl<'a> ExclusionMatcher<'a> {
    fn new(exclusions: &'a Exclusions, roots: &Roots, cwd: &Path) -> Self {
        let mut matcher = Self {
            exclusions,
            aliases: BTreeMap::new(),
            antigravity: None,
            archive: None,
            cwd: cwd.into(),
            roots: BTreeSet::new(),
            chats: PathBuf::new(),
            folders: RefCell::default(),
        };
        for (target, alias) in &exclusions.aliases {
            matcher.aliases.entry(alias).or_default().push(target);
        }
        if !exclusions.is_empty() {
            matcher.antigravity = Store::new(&roots.antigravity_data, cwd);
            matcher.archive = roots
                .archive
                .as_ref()
                .and_then(|root| Store::new(root, cwd));
        }
        if !exclusions.sessions.is_empty() {
            matcher.roots = [
                &roots.antigravity_data,
                &roots.claude_projects,
                &roots.codex_sessions,
                &roots.codex_archived_sessions,
                &roots.cursor_projects,
                &roots.cursor_chats,
                &roots.droid_sessions,
                &roots.opencode_legacy_storage,
                &roots.pi_sessions,
            ]
            .into_iter()
            .chain(&roots.archive)
            .filter(|root| !root.as_os_str().is_empty())
            .map(|root| cwd.join(root))
            .flat_map(|root| [resolved(&root), root])
            .collect();
        }
        if !exclusions.paths.is_empty() {
            matcher.chats = resolved(&cwd.join(&roots.cursor_chats));
        }
        matcher
    }

    fn with_resolved_parent(&self, path: &Path) -> PathBuf {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return resolved(path);
        };
        let mut folders = self.folders.borrow_mut();
        let directory = folders
            .entry(parent.into())
            .or_insert_with(|| resolved(parent));
        directory.join(name)
    }

    fn spellings(&self, path: &Path) -> Vec<PathBuf> {
        let absolute = self.cwd.join(path);
        let parent_resolved = self.with_resolved_parent(&absolute);
        let canonical = fs::canonicalize(&absolute).ok();
        [absolute, parent_resolved]
            .into_iter()
            .chain(canonical)
            .collect()
    }

    fn match_path(&self, path: &Path, matched: &mut Exclusions) {
        if self.exclusions.paths.contains(path) {
            matched.paths.insert(path.to_owned());
        }
        if let Some(targets) = self.aliases.get(path) {
            matched
                .paths
                .extend(targets.iter().map(|target| target.to_path_buf()));
        }
    }

    fn within(&self, path: &Path, store: Option<&Store>) -> bool {
        store.is_some_and(|store| {
            let absolute = self.cwd.join(path);
            absolute.starts_with(&store.path)
                || self
                    .with_resolved_parent(&absolute)
                    .starts_with(&store.resolved)
        })
    }

    fn antigravity_companions(&self, id: &str) -> Vec<PathBuf> {
        self.antigravity
            .as_ref()
            .filter(|_| valid_id(id))
            .map_or_else(Vec::new, |store| antigravity::local_paths(&store.path, id))
    }

    // A listed Antigravity folder covers the live store, not archived copies outside it.
    fn listed_companions(&self, id: &str) -> Exclusions {
        let mut matched = Exclusions::empty();
        for path in self.antigravity_companions(id) {
            for spelling in &self.spellings(&path) {
                self.match_path(spelling, &mut matched);
            }
        }
        self.restore_aliases(&mut matched);
        matched
    }

    // Archive format detection opens files before it knows which reader owns them.
    fn archive_companions(&self, path: &Path) -> Exclusions {
        let chat = path.with_extension("");
        let mut matched = self.listed_companions(&antigravity::session_id_from_path(path));
        for companion in [path.with_extension("settings.json"), chat.join("meta.json")]
            .into_iter()
            .chain(sqlite::dependencies(&chat.join("store.db")))
        {
            matched.extend(&self.matching_path(&companion));
        }
        matched
    }

    /// The entries that cover `path` itself. Companion files and session IDs that are not part of a
    /// file or folder name under a store directory are not checked; use `matching` when the key is known.
    pub fn matching_path(&self, path: &Path) -> Exclusions {
        let mut matched = Exclusions::empty();
        if self.exclusions.is_empty() {
            return matched;
        }
        for candidate in &self.spellings(path) {
            for suffix in self
                .roots
                .iter()
                .filter_map(|root| candidate.strip_prefix(root).ok())
            {
                for name in suffix {
                    let name = name.to_string_lossy();
                    matched.sessions.extend(
                        self.exclusions
                            .sessions
                            .iter()
                            .filter(|key| name.contains(&key.id))
                            .cloned(),
                    );
                }
            }
            if !self.exclusions.paths.is_empty() {
                let other = twin(candidate);
                for path in candidate.ancestors().chain(other.as_deref()) {
                    self.match_path(path, &mut matched);
                }
            }
        }
        self.restore_aliases(&mut matched);
        matched
    }

    fn restore_aliases(&self, matched: &mut Exclusions) {
        if self.exclusions.aliases.is_empty() {
            return;
        }
        for path in &matched.paths {
            matched.aliases.extend(
                self.exclusions
                    .aliases
                    .range((path.clone(), PathBuf::new())..)
                    .take_while(|(target, _)| target == path)
                    .cloned(),
            );
        }
    }

    fn naming(&self, key: &SessionKey) -> Exclusions {
        let parent = devin_parent(key);
        Exclusions {
            sessions: std::iter::once(key)
                .chain(parent.as_ref())
                .filter(|key| self.exclusions.sessions.contains(*key))
                .cloned()
                .collect(),
            ..Exclusions::empty()
        }
    }

    // Cached rows can predate the chat folder and omit it from their dependencies.
    fn holds_chat(&self, listed: &Path, id: &str) -> bool {
        Path::new(id).file_name().is_some_and(|name| name == id)
            && listed.starts_with(&self.chats)
            && (listed.ends_with(id)
                || listed.parent().is_some_and(|chat| chat.ends_with(id))
                || fs::symlink_metadata(listed.join(id)).is_ok())
    }

    /// All overlapping entries for this session and its dependencies.
    pub fn matching(&self, key: &SessionKey, dependencies: &[PathBuf]) -> Exclusions {
        if self.exclusions.is_empty() {
            return Exclusions::empty();
        }
        let mut matched = self.naming(key);
        for path in dependencies {
            matched.extend(&self.matching_path(path));
        }
        let source = dependencies.first();
        if let Some(path) = source.filter(|path| self.within(path, self.archive.as_ref())) {
            matched.extend(&self.archive_companions(path));
        }
        if key.agent == Agent::Antigravity {
            matched.extend(&self.listed_companions(&key.id));
            if source.is_none_or(|path| self.within(path, self.antigravity.as_ref())) {
                for path in self.antigravity_companions(&key.id) {
                    matched.extend(&self.matching_path(&path));
                }
            }
        }
        if key.agent == Agent::Cursor && !self.exclusions.paths.is_empty() {
            let parent = dependencies.first().and_then(|path| cursor::parent(path));
            matched.paths.extend(
                self.exclusions
                    .paths
                    .iter()
                    .filter(|listed| {
                        self.holds_chat(listed, &key.id)
                            || parent
                                .as_deref()
                                .is_some_and(|id| self.holds_chat(listed, id))
                    })
                    .cloned(),
            );
            self.restore_aliases(&mut matched);
        }
        matched
    }
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct ExclusionMatches {
    pub entries: Exclusions,
    pub folders: bool,
    pub left_out: bool,
}

pub(crate) struct Guard<'a> {
    matcher: ExclusionMatcher<'a>,
    met: RefCell<ExclusionMatches>,
}

impl<'a> Guard<'a> {
    pub(crate) fn new(ctx: &'a DiscoveryContext) -> Result<Self> {
        let cwd = if ctx.exclusions().is_empty() {
            PathBuf::new()
        } else {
            std::env::current_dir().map_err(|source| Error::Io {
                path: ".".into(),
                source,
            })?
        };
        Ok(Self {
            matcher: ctx.exclusions().matcher(&ctx.roots, &cwd),
            met: RefCell::default(),
        })
    }

    pub(crate) fn for_discovery(
        bound: &DiscoveryContext,
        ctx: &'a DiscoveryContext,
    ) -> Result<Self> {
        if bound.exclusions() != ctx.exclusions()
            || bound.indexing != ctx.indexing
            || (!ctx.exclusions().is_empty() && bound.roots != ctx.roots)
        {
            return Err(Error::InvalidArgument(
                "source and discovery policies differ".into(),
            ));
        }
        Self::new(ctx)
    }

    pub(crate) const fn exclusions(&self) -> &Exclusions {
        self.matcher.exclusions
    }

    pub(crate) fn met(&self) -> ExclusionMatches {
        self.met.take()
    }

    pub(crate) fn refresh_paths(&self) {
        self.matcher.folders.borrow_mut().clear();
    }

    pub(crate) fn excluded(&self) -> Error {
        Error::Excluded(self.met.borrow().entries.clone())
    }

    fn record(&self, entries: Exclusions) -> bool {
        if entries.is_empty() {
            return false;
        }
        let mut met = self.met.borrow_mut();
        met.entries.sessions.extend(entries.sessions);
        met.entries.paths.extend(entries.paths);
        met.entries.aliases.extend(entries.aliases);
        met.left_out = true;
        true
    }

    pub(crate) fn hides(&self, path: &Path) -> bool {
        if self.record(self.matcher.matching_path(path)) {
            self.met.borrow_mut().folders |= self.matcher.cwd.join(path).is_dir();
            return true;
        }
        false
    }

    pub(crate) fn hides_any<'p>(&self, paths: impl IntoIterator<Item = &'p PathBuf>) -> bool {
        paths
            .into_iter()
            .fold(false, |hidden, path| self.hides(path) | hidden)
    }

    pub(crate) fn hides_if_archived(&self, path: &Path) -> bool {
        self.matcher.within(path, self.matcher.archive.as_ref()) && self.hides_archive(path)
    }

    pub(crate) fn in_antigravity_store(&self, path: &Path) -> bool {
        self.matcher.within(path, self.matcher.antigravity.as_ref())
    }

    pub(crate) fn lists_companion(&self, id: &str) -> bool {
        self.record(self.matcher.listed_companions(id))
    }

    pub(crate) fn hides_archive(&self, path: &Path) -> bool {
        if self.exclusions().is_empty() {
            return false;
        }
        self.hides(path) | self.record(self.matcher.archive_companions(path))
    }

    pub(crate) fn lists(&self, key: &SessionKey) -> bool {
        !self.exclusions().sessions.is_empty() && self.record(self.matcher.naming(key))
    }

    pub(crate) fn lists_id(&self, agent: Agent, id: &str) -> bool {
        !self.exclusions().sessions.is_empty()
            && self.lists(&SessionKey {
                agent,
                id: id.into(),
            })
    }

    pub(crate) fn devin_parents(&self) -> BTreeSet<&str> {
        self.exclusions()
            .sessions
            .iter()
            .filter(|key| key.agent == Agent::Devin)
            .filter_map(|key| key.id.split_once('/').map(|(parent, _)| parent))
            .collect()
    }

    pub(crate) fn excludes(&self, key: &SessionKey, dependencies: &[PathBuf]) -> bool {
        self.record(self.matcher.matching(key, dependencies))
    }

    pub(crate) fn ids(&self, agent: Agent) -> String {
        let ids: Vec<_> = self
            .exclusions()
            .sessions
            .iter()
            .filter(|key| key.agent == agent)
            .map(|key| key.id.as_str())
            .collect();
        serde_json::json!(ids).to_string()
    }

    pub(crate) fn check_raw(&self, raw: &RawSession) -> Result<()> {
        if self.exclusions().is_empty() {
            return Ok(());
        }
        let listed = self.excludes(&raw.key, &raw.dependencies);
        let hidden = raw
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| self.hides_any(&sqlite::dependencies(&snapshot.database)));
        if listed || hidden {
            return Err(Error::Excluded(self.met().entries));
        }
        if let Some(snapshot) = &raw.snapshot {
            let directory = snapshot.directory.path();
            if snapshot.database != directory.join("snapshot.db")
                || !fs::symlink_metadata(directory).is_ok_and(|meta| meta.is_dir())
                || !fs::symlink_metadata(&snapshot.database).is_ok_and(|meta| meta.is_file())
            {
                return Err(Error::InvalidArgument("invalid private snapshot".into()));
            }
            for path in sqlite::dependencies(&snapshot.database).iter().skip(1) {
                sqlite::regular(path)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Inventory, resolve_roots,
        sources::{Fingerprint, PrivateSnapshot},
    };
    use std::{os::unix::fs::symlink, sync::Arc};

    fn list(sessions: &[&str], paths: &[PathBuf]) -> Exclusions {
        let data = serde_json::json!({"version":1, "sessions":sessions, "paths":paths});
        Exclusions::parse(data.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn checks_input_and_serialized_policy() {
        for invalid in [
            "[1,[],[]]",
            r#"{"version":1,"sessions":[]}"#,
            r#"{"version":1,"sessions":[],"paths":[],"other":true}"#,
            r#"{"version":1,"sessions":[],"paths":["relative"]}"#,
            r#"{"version":2,"sessions":[],"paths":[]}"#,
            r#"{"version":1,"sessions":["codex:x/y"],"paths":[]}"#,
            r#"{"version":1,"sessions":["devin:x/y/z"],"paths":[]}"#,
            r#"{"version":1,"sessions":["pi: "],"paths":[]}"#,
        ] {
            assert!(Exclusions::parse(invalid.as_bytes()).is_err());
        }
        let dir = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(dir.path(), &BTreeMap::new()).unwrap(), 1);
        let bound = ctx
            .clone()
            .with_exclusions(list(&["devin:main/child"], &[dir.path().join("gone")]))
            .with_indexing();
        let serialized = serde_json::to_string(&bound).unwrap();
        assert_eq!(
            serde_json::from_str::<DiscoveryContext>(&serialized).unwrap(),
            bound
        );
        assert!(
            serde_json::from_str::<DiscoveryContext>(&serialized.replace("main/child", "bad*"))
                .is_err()
        );
        assert!(Guard::for_discovery(&bound, &ctx).is_err());
    }

    #[test]
    fn restored_lists_keep_the_original_identity_of_a_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let list = list(&[], std::slice::from_ref(&missing));
        let serialized = serde_json::to_string(&list).unwrap();
        symlink(dir.path(), &missing).unwrap();
        let restored: Exclusions = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored, list);
        assert!(restored.covers(&list));
        assert!(restored.without(&list).is_empty());
    }

    #[test]
    fn a_link_inside_a_listed_folder_matches_through_a_directory_alias() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let held = roots.claude_projects.join("held");
        fs::create_dir_all(&held).unwrap();
        symlink(&held, dir.path().join("alias")).unwrap();
        let target = dir.path().join("outside");
        fs::write(&target, []).unwrap();
        symlink(target, held.join("file.jsonl")).unwrap();
        let list = list(&["pi:held"], &[held]);
        let key = "claude:any".parse().unwrap();
        let dependencies = [dir.path().join("alias/file.jsonl")];
        assert_eq!(list.matching(&roots, dir.path(), &key, &dependencies), list);
    }

    #[test]
    fn relative_dependencies_match_aliases_twins_and_all_names_below_roots() {
        let dir = tempfile::tempdir().unwrap();
        let mut roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        roots.codex_sessions = "inside".into();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        symlink(&real, dir.path().join("inside")).unwrap();
        let plain = real.join("roll-A.jsonl");
        fs::write(&plain, []).unwrap();
        symlink(&plain, dir.path().join("link")).unwrap();
        let named = list(&["pi:roll", "codex:A"], &[]);
        let covered = list(
            &[],
            &[real.clone(), real.join("missing/../roll-A.jsonl.zst")],
        );
        let exclusions = named.clone().union(covered);
        let matcher = exclusions.matcher(&roots, dir.path());
        let key = "claude:any".parse().unwrap();
        for path in ["inside/roll-A.jsonl", "link"] {
            assert_eq!(matcher.matching(&key, &[path.into()]), exclusions);
        }
        let archive = roots.archive.as_ref().unwrap();
        assert_eq!(
            matcher.matching(&key, &[archive.join("roll/A.jsonl")]),
            named
        );
        assert!(
            matcher
                .matching(&key, &[archive.join("Roll/a"), dir.path().join("roll-A")])
                .is_empty()
        );
    }

    #[test]
    fn reports_devin_parent_and_child_and_cursor_parent_chat() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let devin = list(&["devin:parent", "devin:parent/agent"], &[]);
        let chat = list(&[], &[roots.cursor_chats.join("hash/chat/store.db")]);
        let all = devin.clone().union(chat.clone());
        let matcher = all.matcher(&roots, dir.path());
        assert_eq!(
            matcher.matching(&"devin:parent/agent".parse().unwrap(), &[]),
            devin
        );
        assert_eq!(
            matcher.matching(
                &"cursor:other".parse().unwrap(),
                &["chat/subagents/other.jsonl".into()]
            ),
            chat
        );
    }

    #[test]
    fn omission_reports_are_scoped_and_preserve_completeness() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let held = list(&[], &[dir.path().to_owned()]);
        let ctx = DiscoveryContext::new(roots, 1)
            .with_exclusions(held.clone().union(list(&["pi:absent"], &[])));
        let guard = Guard::new(&ctx).unwrap();
        assert!(guard.hides(dir.path()));
        let mut inventory = Inventory {
            matches: guard.met(),
            ..Inventory::default()
        };
        assert!(inventory.matches.folders);
        assert_eq!(inventory.matches.entries, held);
        inventory.discovery.complete_agents.insert(Agent::Pi);
        let discovery = inventory.into_discovery(Agent::Pi);
        assert!(discovery.complete_agents.contains(&Agent::Pi));
        assert_eq!(discovery.advisories[0].code, "sessions_excluded");
        assert_eq!(guard.met(), ExclusionMatches::default());
        assert_eq!(Guard::new(&ctx).unwrap().met(), ExclusionMatches::default());
    }

    #[test]
    fn checks_supplied_snapshot_sidecars_and_claimed_dependencies_together() {
        let directory = tempfile::tempdir().unwrap();
        let roots = resolve_roots(directory.path(), &BTreeMap::new()).unwrap();
        let database = directory.path().join("copy.db");
        let dependency = directory.path().join("claimed");
        let held = list(
            &[],
            &[dependency.clone(), directory.path().join("copy.db-wal")],
        );
        let ctx = DiscoveryContext::new(roots, 1).with_exclusions(held.clone());
        let raw = RawSession {
            key: "devin:main".parse().unwrap(),
            source: String::new(),
            dependencies: vec![dependency],
            fingerprint: Fingerprint {
                signature: String::new(),
                title_mark: None,
            },
            snapshot: Some(Arc::new(PrivateSnapshot {
                directory,
                database,
            })),
        };
        assert!(
            matches!(Guard::new(&ctx).unwrap().check_raw(&raw), Err(Error::Excluded(entries)) if entries == held)
        );
    }

    #[test]
    fn a_snapshot_link_cannot_bypass_a_listed_target_sidecar() {
        let home = tempfile::tempdir().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("snapshot.db");
        let target = home.path().join("real.db");
        fs::write(&target, []).unwrap();
        symlink(&target, &database).unwrap();
        let roots = resolve_roots(home.path(), &BTreeMap::new()).unwrap();
        let held = list(&[], &[target.with_file_name("real.db-wal")]);
        let ctx = DiscoveryContext::new(roots, 1).with_exclusions(held);
        let raw = RawSession {
            key: "devin:main".parse().unwrap(),
            source: String::new(),
            dependencies: Vec::new(),
            fingerprint: Fingerprint {
                signature: String::new(),
                title_mark: None,
            },
            snapshot: Some(Arc::new(PrivateSnapshot {
                directory,
                database,
            })),
        };
        assert!(matches!(
            Guard::new(&ctx).unwrap().check_raw(&raw),
            Err(Error::InvalidArgument(message)) if message == "invalid private snapshot"
        ));
    }
}
