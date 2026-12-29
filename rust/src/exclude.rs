use crate::{
    Agent, DiscoveryContext, Error, Result, Roots, SessionKey,
    sources::{RawSession, antigravity, cursor, sqlite, valid_id, value::io},
};
use rustix::{
    fd::OwnedFd,
    fs::{self as rfs, AtFlags, FileType, Stat},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use serde_json::error::Category;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind::{NotADirectory, NotFound},
    path::{Component, Path, PathBuf},
};

const VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Inode {
    dev: u64,
    ino: u64,
}

impl Inode {
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    const fn from_stat(stat: &Stat) -> Self {
        Self {
            dev: stat.st_dev as u64,
            ino: stat.st_ino as u64,
        }
    }
}

pub(crate) fn same_inode(a: &Stat, b: &Stat) -> bool {
    (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
}

/// A directory entry the exclusion list does not cover. Only [`Exclusions::admit`] makes one.
pub(crate) struct Admitted(Stat);

impl Admitted {
    pub(crate) const fn stat(&self) -> &Stat {
        &self.0
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ParseErrorStyle {
    Detailed,
    Redacted,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Stored", into = "Stored")]
pub struct Exclusions {
    sessions: BTreeSet<SessionKey>,
    paths: BTreeSet<PathBuf>,
    aliases: BTreeSet<(PathBuf, PathBuf)>,
    identities: BTreeMap<Inode, BTreeSet<PathBuf>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    sessions: BTreeSet<SessionKey>,
    paths: BTreeSet<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    aliases: BTreeSet<(PathBuf, PathBuf)>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    identities: BTreeSet<(PathBuf, u64, u64)>,
}

impl From<Exclusions> for Stored {
    fn from(value: Exclusions) -> Self {
        let identities = value
            .identities
            .into_iter()
            .flat_map(|(inode, targets)| {
                targets
                    .into_iter()
                    .map(move |target| (target, inode.dev, inode.ino))
            })
            .collect();
        Self {
            sessions: value.sessions,
            paths: value.paths,
            aliases: value.aliases,
            identities,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u64,
    sessions: Vec<String>,
    paths: Vec<String>,
}

/// A validated exclusion list whose listed paths have not been inspected on the filesystem yet.
#[derive(Debug)]
pub(crate) struct ParsedList {
    sessions: BTreeSet<SessionKey>,
    paths: Vec<PathBuf>,
}

fn redacted(detail: &str) -> Error {
    Error::InvalidArgument(format!("invalid exclusion list: {detail}"))
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return true;
    }
    // Listed session IDs are validated ASCII, so ASCII byte windows align with UTF-8 boundaries.
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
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

fn valid_session_key(key: &SessionKey) -> bool {
    match key.id.split_once('/') {
        Some((parent, agent)) => key.agent == Agent::Devin && valid_id(parent) && valid_id(agent),
        None => valid_id(&key.id),
    }
}

fn check_id(key: &SessionKey) -> Result<()> {
    if !valid_session_key(key) {
        return Err(Error::InvalidArgument("invalid session reference".into()));
    }
    Ok(())
}

fn has_nul(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().contains(&0)
}

fn check_path(path: &Path) -> Result<()> {
    if has_nul(path) {
        return Err(Error::InvalidArgument("path contains NUL".into()));
    }
    if path.is_absolute() {
        return Ok(());
    }
    Err(Error::InvalidArgument(format!(
        "path is not absolute: {}",
        path.display()
    )))
}

fn normalize_components(path: &Path) -> PathBuf {
    // Rebuilding drops trailing slashes and `.`, which would make a file look missing.
    path.components().collect()
}

fn has_parent_dir(path: &Path) -> bool {
    path.components().any(|part| part == Component::ParentDir)
}

// macOS shows the data volume's folders both at `/` and below this prefix.
fn without_data_volume(path: PathBuf) -> PathBuf {
    match path.strip_prefix("/System/Volumes/Data") {
        Ok(rest) if cfg!(target_os = "macos") => Path::new("/").join(rest),
        _ => path,
    }
}

fn join_suffix(base: PathBuf, rest: &Path) -> PathBuf {
    if rest.as_os_str().is_empty() {
        base
    } else {
        base.join(rest)
    }
}

fn identify(path: &Path) -> Result<Option<Inode>> {
    match rfs::stat(path) {
        Ok(stat) => Ok(Some(Inode::from_stat(&stat))),
        Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
        Err(err) => Err(io(path, err.into())),
    }
}

// `physical` resolves symlinks before each `..`, as the kernel would.
fn collapse(path: &Path, physical: bool) -> Result<PathBuf> {
    let mut collapsed = PathBuf::new();
    for component in path.components() {
        if component != Component::ParentDir {
            collapsed.push(component);
            continue;
        }
        if physical {
            match fs::canonicalize(&collapsed) {
                Ok(real) => collapsed = without_data_volume(real),
                Err(err) if matches!(err.kind(), NotFound | NotADirectory) => (),
                Err(err) => return Err(io(&collapsed, err)),
            }
        }
        collapsed.pop();
    }
    Ok(collapsed)
}

/// Resolves symlinks in the longest existing prefix, failing on errors such as `PermissionDenied`.
fn canonical_prefix(path: &Path) -> Result<PathBuf> {
    for ancestor in path.ancestors() {
        match fs::canonicalize(ancestor) {
            Ok(real) => {
                let rest = path
                    .strip_prefix(ancestor)
                    .unwrap_or_else(|_| Path::new(""));
                return Ok(without_data_volume(join_suffix(real, rest)));
            }
            Err(err) if matches!(err.kind(), NotFound | NotADirectory) => {}
            Err(err) => return Err(io(ancestor, err)),
        }
    }
    Ok(without_data_volume(path.to_path_buf()))
}

fn canonical_best_effort(path: &Path) -> Option<PathBuf> {
    path.ancestors().find_map(|ancestor| {
        let real = fs::canonicalize(ancestor).ok()?;
        let rest = path.strip_prefix(ancestor).ok()?;
        Some(without_data_volume(join_suffix(real, rest)))
    })
}

fn record_identity(
    identities: &mut BTreeMap<Inode, BTreeSet<PathBuf>>,
    inode: Inode,
    target: &Path,
) {
    identities
        .entry(inode)
        .or_default()
        .insert(target.to_path_buf());
}

fn add_listed_path(list: &mut Exclusions, path: &Path) -> Result<()> {
    let clean = normalize_components(path);
    if let Some(inode) = identify(&clean)? {
        let target = canonical_prefix(&clean)?;
        list.paths.insert(target.clone());
        record_identity(&mut list.identities, inode, &target);
        if let Ok(link_stat) = rfs::lstat(&clean) {
            record_identity(&mut list.identities, Inode::from_stat(&link_stat), &target);
        }
        if clean != target && !has_parent_dir(&clean) {
            list.aliases.insert((target.clone(), clean.clone()));
        }
        let physical = collapse(&clean, true)?;
        if physical != target {
            list.aliases.insert((target.clone(), physical.clone()));
        }
        if let (Some(parent), Some(name)) = (physical.parent(), physical.file_name()) {
            let parent_resolved = canonical_prefix(parent)?.join(name);
            if parent_resolved != target {
                list.aliases.insert((target, parent_resolved));
            }
        }
        return Ok(());
    }

    // The kernel rejects `..` after a missing folder, where the writer may have meant either view.
    let physical = collapse(&clean, true)?;
    let target = canonical_prefix(&physical)?;
    list.paths.insert(target.clone());
    if let Some(inode) = identify(&physical)? {
        record_identity(&mut list.identities, inode, &target);
    }
    if physical != target {
        list.aliases.insert((target.clone(), physical.clone()));
    }

    let lexical = collapse(&clean, false)?;
    if lexical != physical {
        let lex_target = canonical_prefix(&lexical)?;
        if lex_target != target {
            list.aliases.insert((target.clone(), lex_target.clone()));
        }
        if lexical != target && lexical != lex_target {
            list.aliases.insert((target.clone(), lexical.clone()));
        }
        if let Some(inode) = identify(&lexical)? {
            record_identity(&mut list.identities, inode, &target);
        }
    }
    Ok(())
}

impl ParsedList {
    pub(crate) fn load(path: &Path, style: ParseErrorStyle) -> Result<Self> {
        let bytes = fs::read(path).map_err(|source| io(path, source))?;
        Self::parse(&bytes, style)
    }

    pub(crate) fn parse(bytes: &[u8], style: ParseErrorStyle) -> Result<Self> {
        // serde also reads a struct from an array, which the format does not allow.
        if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
            return Err(match style {
                ParseErrorStyle::Detailed => Error::InvalidArgument("not a JSON object".into()),
                ParseErrorStyle::Redacted => redacted("expected a JSON object"),
            });
        }
        // serde's own message can quote the file.
        let document: Document = serde_json::from_slice(bytes).map_err(|err| {
            let problem = if err.classify() == Category::Data {
                "expected only version, sessions and paths, each once and of the right type"
            } else {
                "not valid JSON"
            };
            let (line, column) = (err.line(), err.column());
            redacted(&format!("{problem} (line {line} column {column})"))
        })?;
        if document.version != VERSION {
            return Err(match style {
                ParseErrorStyle::Detailed => {
                    Error::InvalidArgument(format!("unsupported version {}", document.version))
                }
                ParseErrorStyle::Redacted => redacted("unsupported version"),
            });
        }
        let sessions = document
            .sessions
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let key = entry.parse::<SessionKey>().ok().filter(valid_session_key);
                key.ok_or_else(|| match style {
                    ParseErrorStyle::Detailed => {
                        Error::InvalidArgument("invalid session reference".into())
                    }
                    ParseErrorStyle::Redacted => redacted(&format!(
                        "sessions[{index}] is not agent:id with a known agent and an id of ASCII \
                         letters, digits, `-` and `_` (a devin id may add one `/`)"
                    )),
                })
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let paths = document
            .paths
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let path = Path::new(entry);
                match style {
                    ParseErrorStyle::Detailed => {
                        check_path(path)?;
                        Ok(normalize_components(path))
                    }
                    ParseErrorStyle::Redacted => {
                        if path.is_absolute() && !entry.contains('\0') {
                            Ok(normalize_components(path))
                        } else {
                            Err(redacted(&format!(
                                "paths[{index}] is not an absolute path without NUL"
                            )))
                        }
                    }
                }
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { sessions, paths })
    }

    pub(crate) fn resolve(self) -> Result<Exclusions> {
        let mut list = Exclusions {
            sessions: self.sessions,
            ..Exclusions::empty()
        };
        for path in &self.paths {
            add_listed_path(&mut list, path)?;
        }
        Ok(list)
    }
}

impl TryFrom<Stored> for Exclusions {
    type Error = Error;

    fn try_from(
        Stored {
            sessions,
            paths,
            aliases,
            identities: stored_identities,
        }: Stored,
    ) -> Result<Self> {
        sessions.iter().try_for_each(check_id)?;
        for path in paths.iter().chain(aliases.iter().map(|(_, alias)| alias)) {
            check_path(path)?;
            if has_parent_dir(path) {
                return Err(Error::InvalidArgument(
                    "invalid stored exclusion path".into(),
                ));
            }
        }
        if aliases.iter().any(|(target, _)| !paths.contains(target))
            || stored_identities
                .iter()
                .any(|(target, _, _)| !paths.contains(target))
        {
            return Err(Error::InvalidArgument("unknown exclusion target".into()));
        }
        let mut identities = BTreeMap::new();
        for (target, dev, ino) in stored_identities {
            record_identity(&mut identities, Inode { dev, ino }, &target);
        }
        Ok(Self {
            sessions,
            paths,
            aliases,
            identities,
        })
    }
}

impl Exclusions {
    pub(crate) const fn empty() -> Self {
        Self {
            sessions: BTreeSet::new(),
            paths: BTreeSet::new(),
            aliases: BTreeSet::new(),
            identities: BTreeMap::new(),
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
            add_listed_path(&mut list, &path)?;
        }
        Ok(list)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ParsedList::parse(bytes, ParseErrorStyle::Detailed)?.resolve()
    }

    pub fn load(path: &Path) -> Result<Self> {
        ParsedList::load(path, ParseErrorStyle::Detailed)?.resolve()
    }

    #[must_use]
    pub fn union(mut self, other: Self) -> Self {
        self.extend(other);
        self
    }

    /// Entries in this list that are absent from `other`.
    #[must_use]
    pub fn without(&self, other: &Self) -> Self {
        let identities = self
            .identities
            .iter()
            .filter_map(|(inode, targets)| {
                let kept: BTreeSet<_> = targets
                    .iter()
                    .filter(|target| !other.paths.contains(*target))
                    .cloned()
                    .collect();
                (!kept.is_empty()).then_some((*inode, kept))
            })
            .collect();
        Self {
            sessions: &self.sessions - &other.sessions,
            paths: &self.paths - &other.paths,
            aliases: self
                .aliases
                .iter()
                .filter(|(target, _)| !other.paths.contains(target))
                .cloned()
                .collect(),
            identities,
        }
    }

    pub fn covers(&self, other: &Self) -> bool {
        self.sessions.is_superset(&other.sessions) && self.paths.is_superset(&other.paths)
    }

    /// Whether a stored diagnostic mentions a listed ID or path.
    pub fn mentioned_in(&self, text: &str) -> bool {
        self.covers_name(text)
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

    fn matching_sessions<'a>(
        &'a self,
        key: &'a SessionKey,
    ) -> impl Iterator<Item = &'a SessionKey> {
        let parent = devin_parent(key);
        self.sessions.iter().filter(move |listed| {
            listed.agent == key.agent
                && (listed.id.eq_ignore_ascii_case(&key.id)
                    || parent
                        .as_ref()
                        .is_some_and(|parent| listed.id.eq_ignore_ascii_case(&parent.id)))
        })
    }

    /// Whether the list names this session, or the Devin session whose rows hold it.
    pub fn lists(&self, key: &SessionKey) -> bool {
        self.matching_sessions(key).next().is_some()
    }

    fn extend(&mut self, other: Self) {
        self.sessions.extend(other.sessions);
        self.paths.extend(other.paths);
        self.aliases.extend(other.aliases);
        for (inode, targets) in other.identities {
            self.identities.entry(inode).or_default().extend(targets);
        }
    }

    pub fn entries(&self) -> Vec<String> {
        self.sessions
            .iter()
            .map(SessionKey::reference)
            .chain(self.paths.iter().map(|path| path.display().to_string()))
            .collect()
    }

    pub(crate) fn covers_name(&self, name: &str) -> bool {
        self.sessions
            .iter()
            .any(|key| contains_ignore_ascii_case(name, &key.id))
    }

    fn covers_path(&self, path: &Path) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let other = twin(path);
        std::iter::once(path)
            .chain(other.as_deref())
            .any(|candidate| {
                self.paths
                    .iter()
                    .chain(self.aliases.iter().map(|(_, alias)| alias))
                    .any(|listed| candidate.starts_with(listed))
            })
    }

    pub(crate) fn covers_identity(&self, stat: &Stat) -> bool {
        self.identities.contains_key(&Inode::from_stat(stat))
    }

    /// The root's other spelling, needed only when paths are listed.
    pub(crate) fn real_root(&self, root: &Path) -> Option<PathBuf> {
        (!self.paths.is_empty())
            .then(|| canonical_best_effort(root))
            .flatten()
    }

    /// Whether the root is a listed path or lies under one.
    pub(crate) fn covers_root(&self, root: &Path) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let real = self.real_root(root);
        std::iter::once(root)
            .chain(real.as_deref())
            .any(|spelling| {
                self.covers_path(spelling)
                    || spelling
                        .ancestors()
                        .any(|dir| rfs::stat(dir).is_ok_and(|stat| self.covers_identity(&stat)))
            })
    }

    pub(crate) fn match_name(&self, name: &str, matched: &mut ExclusionMatches) -> bool {
        let mut hit = false;
        for key in &self.sessions {
            if contains_ignore_ascii_case(name, &key.id) {
                matched.entries.sessions.insert(key.clone());
                hit = true;
            }
        }
        if hit {
            matched.left_out = true;
        }
        hit
    }

    fn record_path_matches(&self, path: &Path, matched: &mut ExclusionMatches) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let other = twin(path);
        let mut hit = false;
        for candidate in std::iter::once(path).chain(other.as_deref()) {
            for listed in &self.paths {
                if candidate.starts_with(listed) {
                    matched.entries.paths.insert(listed.clone());
                    hit = true;
                }
            }
            for (target, alias) in &self.aliases {
                if candidate.starts_with(alias) {
                    matched.entries.paths.insert(target.clone());
                    hit = true;
                }
            }
        }
        hit
    }

    pub(crate) fn match_identity(
        &self,
        stat: &Stat,
        is_dir: bool,
        matched: &mut ExclusionMatches,
    ) -> bool {
        let Some(targets) = self.identities.get(&Inode::from_stat(stat)) else {
            return false;
        };
        matched.entries.paths.extend(targets.iter().cloned());
        matched.left_out = true;
        matched.folders |= is_dir;
        true
    }

    /// Whether the root is a listed path or lies under one, recording every matching entry.
    pub(crate) fn match_root(&self, root: &Path, matched: &mut ExclusionMatches) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let real = self.real_root(root);
        let mut hit = false;
        for spelling in std::iter::once(root).chain(real.as_deref()) {
            hit |= self.record_path_matches(spelling, matched);
            for dir in spelling.ancestors() {
                if let Ok(stat) = rfs::stat(dir) {
                    hit |= self.match_identity(&stat, true, matched);
                }
            }
        }
        if hit {
            matched.left_out = true;
            matched.folders = true;
        }
        hit
    }

    /// Whether a listed path covers `path` below `root`, in either spelling of the root, recording
    /// every matching entry.
    pub(crate) fn match_below(
        &self,
        path: &Path,
        root: &Path,
        real_root: Option<&Path>,
        matched: &mut ExclusionMatches,
    ) -> bool {
        let mut hit = self.record_path_matches(path, matched);
        if let Some((real, rest)) = real_root.zip(path.strip_prefix(root).ok()) {
            hit |= self.record_path_matches(&real.join(rest), matched);
        }
        if hit {
            matched.left_out = true;
        }
        hit
    }

    /// Stats an entry without opening it. `None` is an excluded entry.
    pub(crate) fn admit(
        &self,
        parent: &OwnedFd,
        name: &str,
        path: &Path,
        root: &Path,
        real_root: Option<&Path>,
        matched: &mut ExclusionMatches,
    ) -> std::result::Result<Option<Admitted>, Errno> {
        let stat = rfs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let is_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
        let by_path = self.match_below(path, root, real_root, matched);
        let by_name = self.match_name(name, matched);
        let by_identity = self.match_identity(&stat, is_dir, matched);
        let excluded = by_path || by_name || by_identity;
        if excluded {
            matched.left_out = true;
            matched.folders |= is_dir;
        }
        Ok((!excluded).then_some(Admitted(stat)))
    }

    pub(crate) fn finalize_matches(&self, matched: &mut ExclusionMatches) {
        if matched.entries.paths.is_empty() {
            return;
        }
        if !self.aliases.is_empty() {
            for path in &matched.entries.paths {
                matched.entries.aliases.extend(
                    self.aliases
                        .range((path.clone(), PathBuf::new())..)
                        .take_while(|(target, _)| target == path)
                        .cloned(),
                );
            }
        }
        for (inode, targets) in &self.identities {
            for target in targets {
                if matched.entries.paths.contains(target) {
                    record_identity(&mut matched.entries.identities, *inode, target);
                }
            }
        }
    }
}

pub(crate) fn source_identity(path: &Path) -> Result<PathBuf> {
    let physical = collapse(&normalize_components(path), true)?;
    canonical_prefix(&physical)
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
    path_identities: BTreeMap<&'a Path, Vec<Inode>>,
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
    let clean = normalize_components(path);
    collapse(&clean, true).ok().map_or_else(
        || without_data_volume(clean),
        |physical| {
            canonical_best_effort(&physical).unwrap_or_else(|| without_data_volume(physical))
        },
    )
}

impl<'a> ExclusionMatcher<'a> {
    fn new(exclusions: &'a Exclusions, roots: &Roots, cwd: &Path) -> Self {
        let mut matcher = Self {
            exclusions,
            aliases: BTreeMap::new(),
            path_identities: BTreeMap::new(),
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
        for (inode, targets) in &exclusions.identities {
            for target in targets {
                matcher
                    .path_identities
                    .entry(target)
                    .or_default()
                    .push(*inode);
            }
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
        let canonical = fs::canonicalize(&absolute).ok().map(without_data_volume);
        let mut spellings = Vec::with_capacity(3);
        spellings.push(absolute);
        if parent_resolved != spellings[0] {
            spellings.push(parent_resolved);
        }
        if let Some(canonical) = canonical
            && !spellings.contains(&canonical)
        {
            spellings.push(canonical);
        }
        spellings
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

    fn match_identity(&self, path: &Path, matched: &mut Exclusions) {
        if let Ok(stat) = rfs::lstat(path) {
            if let Some(targets) = self.exclusions.identities.get(&Inode::from_stat(&stat)) {
                matched.paths.extend(targets.iter().cloned());
            }
            if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
                && let Ok(target_stat) = rfs::stat(path)
                && let Some(targets) = self
                    .exclusions
                    .identities
                    .get(&Inode::from_stat(&target_stat))
            {
                matched.paths.extend(targets.iter().cloned());
            }
        }
    }

    fn match_identities(&self, path: &Path, matched: &mut Exclusions) {
        if self.exclusions.identities.is_empty() {
            return;
        }
        for candidate in path.ancestors() {
            self.match_identity(candidate, matched);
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
            if !self.exclusions.identities.is_empty() {
                self.match_identity(&path, &mut matched);
            }
        }
        self.restore_metadata(&mut matched);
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
            matched.extend(self.matching_path(&companion));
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
        let spellings = self.spellings(path);
        for candidate in &spellings {
            if !self.exclusions.sessions.is_empty() {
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
                                .filter(|key| contains_ignore_ascii_case(&name, &key.id))
                                .cloned(),
                        );
                    }
                }
            }
            if !self.exclusions.paths.is_empty() {
                let other = twin(candidate);
                for ancestor in candidate.ancestors().chain(other.as_deref()) {
                    self.match_path(ancestor, &mut matched);
                }
            }
            self.match_identities(candidate, &mut matched);
        }
        self.restore_metadata(&mut matched);
        matched
    }

    fn restore_metadata(&self, matched: &mut Exclusions) {
        if matched.paths.is_empty() {
            return;
        }
        if !self.exclusions.aliases.is_empty() {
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
        if !self.path_identities.is_empty() {
            for path in &matched.paths {
                if let Some(inodes) = self.path_identities.get(path.as_path()) {
                    for inode in inodes {
                        record_identity(&mut matched.identities, *inode, path);
                    }
                }
            }
        }
    }

    fn naming(&self, key: &SessionKey) -> Exclusions {
        Exclusions {
            sessions: self.exclusions.matching_sessions(key).cloned().collect(),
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
            matched.extend(self.matching_path(path));
        }
        let source = dependencies.first();
        if let Some(path) = source.filter(|path| self.within(path, self.archive.as_ref())) {
            matched.extend(self.archive_companions(path));
        }
        if key.agent == Agent::Antigravity {
            matched.extend(self.listed_companions(&key.id));
            if source.is_none_or(|path| self.within(path, self.antigravity.as_ref())) {
                for path in self.antigravity_companions(&key.id) {
                    matched.extend(self.matching_path(&path));
                }
            }
        }
        if key.agent == Agent::Cursor && !self.exclusions.paths.is_empty() {
            let parent = dependencies.first().and_then(|path| cursor::parent(path));
            let matches_chat = |listed: &Path| {
                self.holds_chat(listed, &key.id)
                    || parent
                        .as_deref()
                        .is_some_and(|id| self.holds_chat(listed, id))
            };
            matched.paths.extend(
                self.exclusions
                    .paths
                    .iter()
                    .filter(|listed| matches_chat(listed))
                    .cloned(),
            );
            matched.paths.extend(
                self.exclusions
                    .aliases
                    .iter()
                    .filter(|(_, alias)| matches_chat(alias))
                    .map(|(target, _)| target.clone()),
            );
            self.restore_metadata(&mut matched);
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

impl ExclusionMatches {
    pub(crate) fn extend(&mut self, other: Self) {
        self.entries.extend(other.entries);
        self.folders |= other.folders;
        self.left_out |= other.left_out;
    }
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
        met.entries.extend(entries);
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
            r#"{"version":1,"sessions":[],"paths":["/a\u0000b"]}"#,
            r#"{"version":2,"sessions":[],"paths":[]}"#,
            r#"{"version":1,"sessions":["codex:x/y"],"paths":[]}"#,
            r#"{"version":1,"sessions":["devin:x/y/z"],"paths":[]}"#,
            r#"{"version":1,"sessions":["pi: "],"paths":[]}"#,
        ] {
            assert!(
                matches!(
                    Exclusions::parse(invalid.as_bytes()),
                    Err(Error::InvalidArgument(_))
                ),
                "{invalid}"
            );
        }
        assert!(matches!(
            Exclusions::new(BTreeSet::new(), [PathBuf::from("/a\0b")]),
            Err(Error::InvalidArgument(_))
        ));
        let relative = br#"{"version":1,"sessions":[],"paths":["PRIVATE/relative"]}"#;
        assert!(
            Exclusions::parse(relative)
                .unwrap_err()
                .to_string()
                .contains("path is not absolute: PRIVATE/relative")
        );
        let redacted_err = ParsedList::parse(relative, ParseErrorStyle::Redacted)
            .unwrap_err()
            .to_string();
        assert!(redacted_err.contains("paths[0] is not an absolute path without NUL"));
        assert!(!redacted_err.contains("PRIVATE"));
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
        for path in [archive.join("roll/A.jsonl"), archive.join("Roll/a")] {
            assert_eq!(matcher.matching(&key, &[path]), named);
        }
        assert!(
            matcher
                .matching(&key, &[dir.path().join("roll-A")])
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
