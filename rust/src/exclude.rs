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
    borrow::Cow,
    cell::{Ref, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ffi::{OsStr, OsString},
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

fn matching_in_name(
    sessions: &BTreeSet<SessionKey>,
    name: &OsStr,
    matched: &mut BTreeSet<SessionKey>,
) {
    let name = name.to_string_lossy();
    matched.extend(
        sessions
            .iter()
            .filter(|key| contains_ignore_ascii_case(&name, &key.id))
            .cloned(),
    );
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
fn collapse_with(
    path: &Path,
    physical: bool,
    mut canonicalize: impl FnMut(&Path) -> std::io::Result<PathBuf>,
) -> Result<PathBuf> {
    let mut collapsed = PathBuf::new();
    for component in path.components() {
        if component != Component::ParentDir {
            collapsed.push(component);
            continue;
        }
        if physical {
            match canonicalize(&collapsed) {
                Ok(real) => collapsed = without_data_volume(real),
                Err(err) if matches!(err.kind(), NotFound | NotADirectory) => (),
                Err(err) => return Err(io(&collapsed, err)),
            }
        }
        collapsed.pop();
    }
    Ok(collapsed)
}

fn collapse(path: &Path, physical: bool) -> Result<PathBuf> {
    collapse_with(path, physical, |p| fs::canonicalize(p))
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

fn canonical_best_effort_with(
    path: &Path,
    mut canonicalize: impl FnMut(&Path) -> std::io::Result<PathBuf>,
) -> Option<PathBuf> {
    path.ancestors().find_map(|ancestor| {
        let real = canonicalize(ancestor).ok()?;
        let rest = path.strip_prefix(ancestor).ok()?;
        Some(without_data_volume(join_suffix(real, rest)))
    })
}

fn canonical_best_effort(path: &Path) -> Option<PathBuf> {
    canonical_best_effort_with(path, |p| fs::canonicalize(p))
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

    pub(crate) fn has_session_ids_for(&self, agent: Agent) -> bool {
        self.sessions.iter().any(|key| key.agent == agent)
    }

    fn matching_sessions<'a>(
        &'a self,
        agent: Agent,
        id: &'a str,
    ) -> impl Iterator<Item = &'a SessionKey> {
        let parent = (agent == Agent::Devin)
            .then(|| id.split_once('/').map(|(parent, _)| parent))
            .flatten();
        self.sessions.iter().filter(move |listed| {
            listed.agent == agent
                && (listed.id.eq_ignore_ascii_case(id)
                    || parent.is_some_and(|parent| listed.id.eq_ignore_ascii_case(parent)))
        })
    }

    /// Whether the list names this session, or the Devin session whose rows hold it.
    pub fn lists(&self, key: &SessionKey) -> bool {
        self.matching_sessions(key.agent, &key.id).next().is_some()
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
            .filter(|real| real != root)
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

fn needs_slow_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    !path.is_absolute()
        || bytes.ends_with(b"/")
        || bytes.ends_with(b"/.")
        || bytes.ends_with(b"/..")
        || bytes.windows(2).any(|w| w == b"//")
        || bytes.windows(3).any(|w| w == b"/./")
        || bytes.windows(4).any(|w| w == b"/../")
}

fn same_or_twin_bytes(candidate: &[u8], listed: &[u8], eq: fn(&[u8], &[u8]) -> bool) -> bool {
    fn strip_zst(bytes: &[u8], eq: fn(&[u8], &[u8]) -> bool) -> Option<&[u8]> {
        (bytes.len() >= 10 && eq(&bytes[bytes.len() - 10..], b".jsonl.zst"))
            .then(|| &bytes[..bytes.len() - 4])
    }
    eq(candidate, listed)
        || strip_zst(candidate, eq).is_some_and(|uncompressed| eq(uncompressed, listed))
        || strip_zst(listed, eq).is_some_and(|uncompressed| eq(candidate, uncompressed))
}

fn leaf_may_match(candidate: &OsStr, listed: &OsStr) -> bool {
    let candidate = candidate.as_encoded_bytes();
    let listed = listed.as_encoded_bytes();
    if cfg!(target_os = "macos") {
        if !candidate.is_ascii() || !listed.is_ascii() {
            return true;
        }
        same_or_twin_bytes(candidate, listed, <[u8]>::eq_ignore_ascii_case)
    } else {
        same_or_twin_bytes(candidate, listed, |a, b| a == b)
    }
}

#[derive(Clone, Copy)]
enum LeafKind {
    Unknown,
    NonSymlink,
}

#[derive(Clone, Copy)]
enum StoreKind {
    Archive,
    Antigravity,
}

fn fold_ascii_path(path: &Path) -> Cow<'_, [u8]> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if cfg!(target_os = "macos") && bytes.iter().any(u8::is_ascii_uppercase) {
        Cow::Owned(bytes.to_ascii_lowercase())
    } else {
        Cow::Borrowed(bytes)
    }
}

fn ascii_prefix_before_non_ascii(path: &Path) -> Option<Vec<u8>> {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        if !component.as_os_str().as_encoded_bytes().is_ascii() {
            return Some(fold_ascii_path(&prefix).into_owned());
        }
        prefix.push(component);
    }
    None
}

fn has_path_prefix(path: &[u8], prefix: &[u8]) -> bool {
    path.starts_with(prefix)
        && (prefix == b"/" || path.len() == prefix.len() || path.get(prefix.len()) == Some(&b'/'))
}

#[derive(Clone, Copy)]
struct FolderFlags(u8);

impl FolderFlags {
    const IN_ARCHIVE: u8 = 1 << 0;
    const IN_ANTIGRAVITY: u8 = 1 << 1;
    const UNDER_ROOT: u8 = 1 << 2;
    const HAS_LISTED_CHILDREN: u8 = 1 << 3;
    const HAS_LISTED_DESCENDANTS: u8 = 1 << 4;

    const fn has(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

enum ParentState {
    Absent,
    Statted { stat: Stat, can_have_children: bool },
    Unprobed,
}

impl ParentState {
    const fn can_have_children(&self) -> bool {
        match *self {
            Self::Absent => false,
            Self::Statted {
                can_have_children, ..
            } => can_have_children,
            Self::Unprobed => true,
        }
    }
}

struct FolderInfo {
    resolved: PathBuf,
    flags: FolderFlags,
    can_have_children: bool,
    sessions: Vec<SessionKey>,
    paths: Vec<PathBuf>,
}

struct ResolvedParent {
    path: PathBuf,
    state: ParentState,
    inherited: Option<Vec<PathBuf>>,
}

#[derive(Default)]
struct CachedPath {
    unknown: Option<CachedMatch>,
    non_symlink: Option<CachedMatch>,
}

enum CachedMatch {
    Empty,
    Matched(Box<Exclusions>),
}

impl CachedMatch {
    fn from_exclusions(entries: &Exclusions) -> Self {
        if entries.is_empty() {
            Self::Empty
        } else {
            Self::Matched(Box::new(entries.clone()))
        }
    }

    fn to_exclusions(&self) -> Exclusions {
        match self {
            Self::Empty => Exclusions::empty(),
            Self::Matched(entries) => (**entries).clone(),
        }
    }
}

impl CachedPath {
    const fn get(&self, kind: LeafKind) -> Option<&CachedMatch> {
        match kind {
            LeafKind::Unknown => self.unknown.as_ref(),
            LeafKind::NonSymlink => self.non_symlink.as_ref(),
        }
    }

    fn set(&mut self, kind: LeafKind, value: CachedMatch) {
        match kind {
            LeafKind::Unknown => self.unknown = Some(value),
            LeafKind::NonSymlink => self.non_symlink = Some(value),
        }
    }
}

#[cfg(test)]
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
struct MatcherStats {
    cache_hits: usize,
    cache_misses: usize,
    leaf_lstat_calls: usize,
    total_lstat_calls: usize,
    realpath_calls: usize,
    companion_cache_hits: usize,
    companion_cache_misses: usize,
}

/// A reusable view of an exclusion list for checking cached session dependencies.
///
/// Create a new matcher when store roots, directory symlinks, directory locations,
/// newly created directories or companion files under store/archive roots, checked files,
/// file symlinks, or file identities change.
pub struct ExclusionMatcher<'a> {
    exclusions: &'a Exclusions,
    aliases: BTreeMap<&'a Path, Vec<&'a Path>>,
    path_identities: BTreeMap<&'a Path, Vec<Inode>>,
    leaf_children: HashMap<&'a Path, Vec<&'a OsStr>>,
    listed_ancestors: HashSet<Vec<u8>>,
    non_ascii_ancestor_prefixes: Vec<Vec<u8>>,
    archive_companion_sessions: Vec<SessionKey>,
    antigravity: Option<Store>,
    archive: Option<Store>,
    cwd: PathBuf,
    roots: BTreeSet<PathBuf>,
    chats: PathBuf,
    folders: RefCell<HashMap<PathBuf, FolderInfo>>,
    paths: RefCell<HashMap<OsString, CachedPath>>,
    companions: RefCell<HashMap<String, CachedMatch>>,
    #[cfg(test)]
    stats: std::cell::Cell<MatcherStats>,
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

fn resolved_with(
    path: &Path,
    mut canonicalize: impl FnMut(&Path) -> std::io::Result<PathBuf>,
) -> PathBuf {
    let clean = normalize_components(path);
    collapse_with(&clean, true, &mut canonicalize)
        .ok()
        .map_or_else(
            || without_data_volume(clean),
            |physical| {
                canonical_best_effort_with(&physical, &mut canonicalize)
                    .unwrap_or_else(|| without_data_volume(physical))
            },
        )
}

fn resolved(path: &Path) -> PathBuf {
    resolved_with(path, |p| fs::canonicalize(p))
}

impl<'a> ExclusionMatcher<'a> {
    fn new(exclusions: &'a Exclusions, roots: &Roots, cwd: &Path) -> Self {
        let mut matcher = Self {
            exclusions,
            aliases: BTreeMap::new(),
            path_identities: BTreeMap::new(),
            leaf_children: HashMap::new(),
            listed_ancestors: HashSet::new(),
            non_ascii_ancestor_prefixes: Vec::new(),
            archive_companion_sessions: Vec::new(),
            antigravity: None,
            archive: None,
            cwd: cwd.into(),
            roots: BTreeSet::new(),
            chats: PathBuf::new(),
            folders: RefCell::default(),
            paths: RefCell::default(),
            companions: RefCell::default(),
            #[cfg(test)]
            stats: std::cell::Cell::default(),
        };
        for (target, alias) in &exclusions.aliases {
            matcher.aliases.entry(alias).or_default().push(target);
            matcher.index_listed_path(alias);
        }
        for path in &exclusions.paths {
            matcher.index_listed_path(path);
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
            let mut companion_sessions = BTreeSet::new();
            for name in std::iter::once(PathBuf::from("meta.json"))
                .chain(sqlite::dependencies(Path::new("store.db")))
            {
                matching_in_name(
                    &exclusions.sessions,
                    name.as_os_str(),
                    &mut companion_sessions,
                );
            }
            matcher.archive_companion_sessions = companion_sessions.into_iter().collect();
        }
        if !exclusions.paths.is_empty() {
            matcher.chats = resolved(&cwd.join(&roots.cursor_chats));
        }
        matcher
    }

    fn index_listed_path(&mut self, path: &'a Path) {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            self.leaf_children.entry(parent).or_default().push(name);
        }
        for ancestor in path.ancestors().skip(1) {
            if cfg!(target_os = "macos")
                && let Some(prefix) = ascii_prefix_before_non_ascii(ancestor)
            {
                if !self.non_ascii_ancestor_prefixes.contains(&prefix) {
                    self.non_ascii_ancestor_prefixes.push(prefix);
                }
            } else {
                self.listed_ancestors
                    .insert(fold_ascii_path(ancestor).into_owned());
            }
        }
    }

    fn may_have_listed_descendants(&self, dir: &Path) -> bool {
        if self.listed_ancestors.is_empty() && self.non_ascii_ancestor_prefixes.is_empty() {
            return false;
        }
        let folded = fold_ascii_path(dir);
        if self
            .non_ascii_ancestor_prefixes
            .iter()
            .any(|prefix| has_path_prefix(folded.as_ref(), prefix))
        {
            return true;
        }
        if self.listed_ancestors.is_empty() {
            return false;
        }
        if cfg!(target_os = "macos") && !dir.as_os_str().as_encoded_bytes().is_ascii() {
            return true;
        }
        self.listed_ancestors.contains(folded.as_ref())
    }

    #[allow(clippy::unused_self)]
    fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
        #[cfg(test)]
        self.update_stats(|stats| stats.realpath_calls += 1);
        fs::canonicalize(path)
    }

    fn resolved(&self, path: &Path) -> PathBuf {
        resolved_with(path, |candidate| self.canonicalize(candidate))
    }

    fn resolve_existing_parent(
        &self,
        parent: &Path,
        candidate: PathBuf,
        stat: Stat,
    ) -> (PathBuf, bool) {
        let file_type = FileType::from_raw_mode(stat.st_mode);
        if file_type != FileType::Symlink {
            let path = if cfg!(target_os = "macos") {
                self.canonicalize(parent)
                    .map_or(candidate, without_data_volume)
            } else {
                candidate
            };
            return (path, file_type == FileType::Directory);
        }
        match self.canonicalize(parent) {
            Ok(real) => (without_data_volume(real), true),
            Err(err) if matches!(err.kind(), NotFound | NotADirectory) => (candidate, false),
            Err(_) => (candidate, true),
        }
    }

    fn resolve_parent(&self, parent: &Path) -> ResolvedParent {
        if needs_slow_path(parent) {
            return ResolvedParent {
                path: self.resolved(parent),
                state: ParentState::Unprobed,
                inherited: None,
            };
        }
        let (Some(grandparent), Some(name)) = (parent.parent(), parent.file_name()) else {
            return ResolvedParent {
                path: self.resolved(parent),
                state: ParentState::Unprobed,
                inherited: None,
            };
        };
        let (gp_resolved, gp_can_have_children, gp_paths) = {
            let info = &self.folders.borrow()[grandparent];
            (
                info.resolved.clone(),
                info.can_have_children,
                info.paths.clone(),
            )
        };
        let candidate = without_data_volume(gp_resolved.join(name));
        let (path, state) = if gp_can_have_children {
            #[cfg(test)]
            self.record_lstat(false);
            match rfs::lstat(parent) {
                Err(Errno::NOENT | Errno::NOTDIR) => (candidate, ParentState::Absent),
                Ok(stat) => {
                    let (path, can_have_children) =
                        self.resolve_existing_parent(parent, candidate, stat);
                    (
                        path,
                        ParentState::Statted {
                            stat,
                            can_have_children,
                        },
                    )
                }
                Err(_) => (candidate, ParentState::Unprobed),
            }
        } else {
            (candidate, ParentState::Absent)
        };
        let inherited = (path.parent() == Some(gp_resolved.as_path())).then_some(gp_paths);
        ResolvedParent {
            path,
            state,
            inherited,
        }
    }

    fn absolute<'p>(&self, path: &'p Path) -> Cow<'p, Path> {
        if path.is_absolute() {
            Cow::Borrowed(path)
        } else {
            Cow::Owned(self.cwd.join(path))
        }
    }

    fn folder_info(&self, parent: &Path) -> Ref<'_, FolderInfo> {
        if !self.folders.borrow().contains_key(parent) {
            let mut missing = Vec::new();
            let mut cursor = parent;
            while !self.folders.borrow().contains_key(cursor) {
                missing.push(cursor);
                if needs_slow_path(cursor) || cursor.file_name().is_none() {
                    break;
                }
                let Some(next) = cursor.parent() else {
                    break;
                };
                cursor = next;
            }
            for dir in missing.into_iter().rev() {
                if !self.folders.borrow().contains_key(dir) {
                    let info = self.compute_folder_info(dir);
                    self.folders.borrow_mut().insert(dir.to_path_buf(), info);
                }
            }
        }
        Ref::map(self.folders.borrow(), |folders| &folders[parent])
    }

    fn compute_folder_info(&self, parent: &Path) -> FolderInfo {
        let resolved_info = self.resolve_parent(parent);
        let resolved_parent = resolved_info.path;
        let in_store = |store: Option<&Store>| {
            store.is_some_and(|store| {
                parent.starts_with(&store.path) || resolved_parent.starts_with(&store.resolved)
            })
        };
        let in_archive = in_store(self.archive.as_ref());
        let in_antigravity = in_store(self.antigravity.as_ref());
        let same_spelling = resolved_parent.as_os_str() == parent.as_os_str();
        let spellings = [
            Some(parent),
            (!same_spelling).then_some(resolved_parent.as_path()),
        ];

        let mut under_root = false;
        let mut matched_sessions = BTreeSet::new();
        if !self.exclusions.sessions.is_empty() {
            for spelling in spellings.into_iter().flatten() {
                for suffix in self
                    .roots
                    .iter()
                    .filter_map(|root| spelling.strip_prefix(root).ok())
                {
                    under_root = true;
                    for name in suffix {
                        matching_in_name(&self.exclusions.sessions, name, &mut matched_sessions);
                    }
                }
            }
        }

        let mut matched_paths = BTreeSet::new();
        let has_listed_children = !self.leaf_children.is_empty()
            && spellings
                .into_iter()
                .flatten()
                .any(|dir| self.leaf_children.contains_key(dir));
        let has_listed_descendants = spellings
            .into_iter()
            .flatten()
            .any(|dir| self.may_have_listed_descendants(dir));
        if !self.exclusions.paths.is_empty() {
            if let Some(paths) = resolved_info.inherited {
                matched_paths.extend(paths);
                for spelling in spellings.into_iter().flatten() {
                    self.match_path_into(spelling, &mut matched_paths);
                }
                if !self.exclusions.identities.is_empty() {
                    match resolved_info.state {
                        ParentState::Absent => {}
                        ParentState::Statted { stat, .. } => {
                            self.match_stat_identity(parent, stat, &mut matched_paths);
                        }
                        ParentState::Unprobed => {
                            for spelling in spellings.into_iter().flatten() {
                                self.match_identity_paths(spelling, &mut matched_paths);
                            }
                        }
                    }
                }
            } else {
                for spelling in spellings.into_iter().flatten() {
                    for ancestor in spelling.ancestors() {
                        self.match_path_into(ancestor, &mut matched_paths);
                    }
                    if !self.exclusions.identities.is_empty() {
                        for ancestor in spelling.ancestors() {
                            self.match_identity_paths(ancestor, &mut matched_paths);
                        }
                    }
                }
            }
        }

        let mut flags = 0_u8;
        if in_archive {
            flags |= FolderFlags::IN_ARCHIVE;
        }
        if in_antigravity {
            flags |= FolderFlags::IN_ANTIGRAVITY;
        }
        if under_root {
            flags |= FolderFlags::UNDER_ROOT;
        }
        if has_listed_children {
            flags |= FolderFlags::HAS_LISTED_CHILDREN;
        }
        if has_listed_descendants {
            flags |= FolderFlags::HAS_LISTED_DESCENDANTS;
        }
        FolderInfo {
            resolved: resolved_parent,
            flags: FolderFlags(flags),
            can_have_children: resolved_info.state.can_have_children(),
            sessions: matched_sessions.into_iter().collect(),
            paths: matched_paths.into_iter().collect(),
        }
    }

    fn with_resolved_parent(&self, path: &Path) -> PathBuf {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return self.resolved(path);
        };
        self.folder_info(parent).resolved.join(name)
    }

    fn spellings(&self, path: &Path) -> Vec<PathBuf> {
        let absolute = self.absolute(path).into_owned();
        let parent_resolved = self.with_resolved_parent(&absolute);
        let canonical = self.canonicalize(&absolute).ok().map(without_data_volume);
        let mut spellings = Vec::with_capacity(3);
        spellings.push(absolute);
        if parent_resolved.as_os_str() != spellings[0].as_os_str() {
            spellings.push(parent_resolved);
        }
        if let Some(canonical) = canonical
            && !spellings
                .iter()
                .any(|existing| existing.as_os_str() == canonical.as_os_str())
        {
            spellings.push(canonical);
        }
        spellings
    }

    fn match_path_into(&self, path: &Path, paths: &mut BTreeSet<PathBuf>) {
        if self.exclusions.paths.contains(path) {
            paths.insert(path.to_owned());
        }
        if let Some(targets) = self.aliases.get(path) {
            paths.extend(targets.iter().map(|target| target.to_path_buf()));
        }
    }

    fn match_path(&self, path: &Path, matched: &mut Exclusions) {
        self.match_path_into(path, &mut matched.paths);
    }

    fn match_stat_identity(&self, path: &Path, stat: Stat, paths: &mut BTreeSet<PathBuf>) {
        if let Some(targets) = self.exclusions.identities.get(&Inode::from_stat(&stat)) {
            paths.extend(targets.iter().cloned());
        }
        if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
            && let Ok(target_stat) = rfs::stat(path)
            && let Some(targets) = self
                .exclusions
                .identities
                .get(&Inode::from_stat(&target_stat))
        {
            paths.extend(targets.iter().cloned());
        }
    }

    fn match_identity_paths(&self, path: &Path, paths: &mut BTreeSet<PathBuf>) {
        #[cfg(test)]
        self.record_lstat(false);
        if let Ok(stat) = rfs::lstat(path) {
            self.match_stat_identity(path, stat, paths);
        }
    }

    fn match_identity(&self, path: &Path, matched: &mut Exclusions) {
        self.match_identity_paths(path, &mut matched.paths);
    }

    fn match_identities(&self, path: &Path, matched: &mut Exclusions) {
        if self.exclusions.identities.is_empty() {
            return;
        }
        for candidate in path.ancestors() {
            self.match_identity(candidate, matched);
        }
    }

    fn within(&self, path: &Path, kind: StoreKind) -> bool {
        let (store, flag) = match kind {
            StoreKind::Archive => (self.archive.as_ref(), FolderFlags::IN_ARCHIVE),
            StoreKind::Antigravity => (self.antigravity.as_ref(), FolderFlags::IN_ANTIGRAVITY),
        };
        let Some(store) = store else {
            return false;
        };
        let absolute = self.absolute(path);
        if !needs_slow_path(&absolute)
            && let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name())
        {
            let folder = self.folder_info(parent);
            if folder.flags.has(flag) {
                return true;
            }
            if store.path.file_name() == Some(name) && absolute.as_ref() == store.path {
                return true;
            }
            if store.resolved.file_name() == Some(name)
                && store.resolved.parent() == Some(folder.resolved.as_path())
            {
                return true;
            }
            return false;
        }
        absolute.starts_with(&store.path)
            || self
                .with_resolved_parent(&absolute)
                .starts_with(&store.resolved)
    }

    fn antigravity_companions(&self, id: &str) -> Vec<PathBuf> {
        self.antigravity
            .as_ref()
            .filter(|_| valid_id(id))
            .map_or_else(Vec::new, |store| antigravity::local_paths(&store.path, id))
    }

    fn match_companion_leaf(&self, absolute: &Path, matched: &mut Exclusions) {
        if needs_slow_path(absolute) {
            for spelling in &self.spellings(absolute) {
                self.match_path(spelling, matched);
            }
            if !self.exclusions.identities.is_empty() {
                self.match_identity(absolute, matched);
            }
            return;
        }
        let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) else {
            return;
        };
        let folder = self.folder_info(parent);
        let may_match = folder.flags.has(FolderFlags::HAS_LISTED_CHILDREN)
            && self.may_match_listed_child(parent, &folder.resolved, name);
        if may_match {
            self.match_path(absolute, matched);
            if folder.resolved.as_os_str() != parent.as_os_str() {
                self.match_path(&folder.resolved.join(name), matched);
            }
        }
        if !folder.can_have_children {
            return;
        }
        #[cfg(test)]
        self.record_lstat(true);
        let Ok(stat) = rfs::lstat(absolute) else {
            return;
        };
        if !self.exclusions.identities.is_empty() {
            self.match_stat_identity(absolute, stat, &mut matched.paths);
        }
        if (FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
            || (cfg!(target_os = "macos") && may_match))
            && let Ok(canonical) = self.canonicalize(absolute).map(without_data_volume)
        {
            self.match_path(&canonical, matched);
        }
    }

    // A listed Antigravity folder covers the live store, not archived copies outside it.
    fn listed_companions(&self, id: &str) -> Exclusions {
        if self.exclusions.paths.is_empty() || !valid_id(id) {
            return Exclusions::empty();
        }
        let Some(store) = self.antigravity.as_ref() else {
            return Exclusions::empty();
        };
        if let Some(cached) = self.companions.borrow().get(id) {
            #[cfg(test)]
            self.update_stats(|stats| stats.companion_cache_hits += 1);
            return cached.to_exclusions();
        }
        #[cfg(test)]
        self.update_stats(|stats| stats.companion_cache_misses += 1);
        let mut matched = Exclusions::empty();
        let skip_transcripts = !needs_slow_path(&store.path) && {
            let folder = self.folder_info(&antigravity::brain_dir(&store.path, id));
            !folder.can_have_children && !folder.flags.has(FolderFlags::HAS_LISTED_DESCENDANTS)
        };
        for path in antigravity::top_level_paths(&store.path, id) {
            self.match_companion_leaf(&path, &mut matched);
        }
        if !skip_transcripts {
            for path in antigravity::export_paths(&store.path, id) {
                self.match_companion_leaf(&path, &mut matched);
            }
        }
        self.restore_metadata(&mut matched);
        self.companions
            .borrow_mut()
            .insert(id.to_owned(), CachedMatch::from_exclusions(&matched));
        matched
    }

    fn apply_skipped_chat_folder(&self, chat_abs: &Path, matched: &mut Exclusions) -> bool {
        if needs_slow_path(chat_abs) {
            return false;
        }
        let folder = self.folder_info(chat_abs);
        if folder.can_have_children || folder.flags.has(FolderFlags::HAS_LISTED_CHILDREN) {
            return false;
        }
        matched.sessions.extend(folder.sessions.iter().cloned());
        if folder.flags.has(FolderFlags::UNDER_ROOT) {
            matched
                .sessions
                .extend(self.archive_companion_sessions.iter().cloned());
        }
        matched.paths.extend(folder.paths.iter().cloned());
        drop(folder);
        self.restore_metadata(matched);
        true
    }

    // Archive format detection opens files before it knows which reader owns them.
    fn archive_companions(&self, path: &Path) -> Exclusions {
        let chat = path.with_extension("");
        let mut matched = if self.exclusions.paths.is_empty() {
            Exclusions::empty()
        } else {
            self.listed_companions(&antigravity::session_id_from_path(path))
        };
        matched.extend(self.matching_path(&path.with_extension("settings.json")));
        let chat_abs = self.absolute(&chat);
        if !self.apply_skipped_chat_folder(&chat_abs, &mut matched) {
            for companion in std::iter::once(chat.join("meta.json"))
                .chain(sqlite::dependencies(&chat.join("store.db")))
            {
                matched.extend(self.matching_path(&companion));
            }
        }
        matched
    }

    fn matching_path_slow(&self, path: &Path) -> Exclusions {
        let mut matched = Exclusions::empty();
        let spellings = self.spellings(path);
        for candidate in &spellings {
            if !self.exclusions.sessions.is_empty() {
                for suffix in self
                    .roots
                    .iter()
                    .filter_map(|root| candidate.strip_prefix(root).ok())
                {
                    for name in suffix {
                        matching_in_name(&self.exclusions.sessions, name, &mut matched.sessions);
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

    fn match_leaf_with_twin(&self, candidate: &Path, matched: &mut Exclusions) {
        self.match_path(candidate, matched);
        if let Some(other) = twin(candidate) {
            self.match_path(&other, matched);
        }
    }

    fn may_match_listed_child(&self, parent: &Path, resolved_parent: &Path, name: &OsStr) -> bool {
        let matches = |dir: &Path| {
            self.leaf_children
                .get(dir)
                .is_some_and(|children| children.iter().any(|listed| leaf_may_match(name, listed)))
        };
        matches(parent)
            || (resolved_parent.as_os_str() != parent.as_os_str() && matches(resolved_parent))
    }

    #[cfg(test)]
    fn update_stats(&self, update: impl FnOnce(&mut MatcherStats)) {
        let mut stats = self.stats.get();
        update(&mut stats);
        self.stats.set(stats);
    }

    #[cfg(test)]
    fn record_lstat(&self, leaf: bool) {
        self.update_stats(|stats| {
            stats.total_lstat_calls += 1;
            if leaf {
                stats.leaf_lstat_calls += 1;
            }
        });
    }

    fn refresh_paths(&self) {
        self.folders.borrow_mut().clear();
        self.paths.borrow_mut().clear();
        self.companions.borrow_mut().clear();
    }

    fn compute_matching_path(&self, absolute: &Path, kind: LeafKind) -> Exclusions {
        if needs_slow_path(absolute) {
            return self.matching_path_slow(absolute);
        }
        let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) else {
            return self.matching_path_slow(absolute);
        };
        let folder = self.folder_info(parent);
        let stat = if !folder.can_have_children
            || (matches!(kind, LeafKind::NonSymlink) && self.exclusions.identities.is_empty())
        {
            None
        } else {
            #[cfg(test)]
            self.record_lstat(true);
            match rfs::lstat(absolute) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                    drop(folder);
                    return self.matching_path_slow(absolute);
                }
                Ok(stat) => Some(stat),
                Err(_) => None,
            }
        };

        let mut matched = Exclusions::empty();
        if !folder.sessions.is_empty() {
            matched.sessions.extend(folder.sessions.iter().cloned());
        }
        if folder.flags.has(FolderFlags::UNDER_ROOT) {
            matching_in_name(&self.exclusions.sessions, name, &mut matched.sessions);
        }
        if !folder.paths.is_empty() {
            matched.paths.extend(folder.paths.iter().cloned());
        }
        if let Some(stat) = stat
            && let Some(targets) = self.exclusions.identities.get(&Inode::from_stat(&stat))
        {
            matched.paths.extend(targets.iter().cloned());
        }
        if folder.flags.has(FolderFlags::HAS_LISTED_CHILDREN)
            && self.may_match_listed_child(parent, &folder.resolved, name)
        {
            self.match_leaf_with_twin(absolute, &mut matched);
            if folder.resolved.as_os_str() != parent.as_os_str() {
                let resolved_leaf = folder.resolved.join(name);
                self.match_leaf_with_twin(&resolved_leaf, &mut matched);
            }
            // APFS may store a different case or Unicode form than the candidate spelling.
            if cfg!(target_os = "macos")
                && folder.can_have_children
                && (stat.is_some() || matches!(kind, LeafKind::NonSymlink))
                && let Ok(canonical) = self.canonicalize(absolute).map(without_data_volume)
            {
                self.match_leaf_with_twin(&canonical, &mut matched);
            }
        }
        self.restore_metadata(&mut matched);
        matched
    }

    fn matching_path_checked(&self, path: &Path, kind: LeafKind) -> Exclusions {
        if self.exclusions.is_empty() {
            return Exclusions::empty();
        }
        let absolute = self.absolute(path);
        if let Some(cached) = self
            .paths
            .borrow()
            .get(absolute.as_os_str())
            .and_then(|entry| entry.get(kind))
        {
            #[cfg(test)]
            self.update_stats(|stats| stats.cache_hits += 1);
            return cached.to_exclusions();
        }
        #[cfg(test)]
        self.update_stats(|stats| stats.cache_misses += 1);
        let matched = self.compute_matching_path(absolute.as_ref(), kind);
        let cached = CachedMatch::from_exclusions(&matched);
        let mut paths = self.paths.borrow_mut();
        if let Some(entry) = paths.get_mut(absolute.as_os_str()) {
            entry.set(kind, cached);
        } else {
            let mut entry = CachedPath::default();
            entry.set(kind, cached);
            paths.insert(absolute.into_owned().into_os_string(), entry);
        }
        matched
    }

    /// The entries that cover `path` itself. Companion files and session IDs that are not part of a
    /// file or folder name under a store directory are not checked; use `matching` when the key is known.
    pub fn matching_path(&self, path: &Path) -> Exclusions {
        self.matching_path_checked(path, LeafKind::Unknown)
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

    fn naming(&self, agent: Agent, id: &str) -> Exclusions {
        Exclusions {
            sessions: self
                .exclusions
                .matching_sessions(agent, id)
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
        let mut matched = self.naming(key.agent, &key.id);
        for path in dependencies {
            matched.extend(self.matching_path(path));
        }
        let source = dependencies.first();
        if let Some(path) = source.filter(|path| self.within(path, StoreKind::Archive)) {
            matched.extend(self.archive_companions(path));
        }
        if key.agent == Agent::Antigravity {
            if source.is_none_or(|path| self.within(path, StoreKind::Antigravity)) {
                for path in self.antigravity_companions(&key.id) {
                    matched.extend(self.matching_path(&path));
                }
            } else {
                matched.extend(self.listed_companions(&key.id));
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
        self.matcher.refresh_paths();
    }

    pub(crate) fn without_recording<R>(&self, f: impl FnOnce() -> R) -> R {
        let saved = self.met.take();
        let result = f();
        self.met.replace(saved);
        result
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
            self.met.borrow_mut().folders |= self.matcher.absolute(path).is_dir();
            return true;
        }
        false
    }

    pub(crate) fn hides_known(&self, path: &Path, file_type: fs::FileType) -> bool {
        let kind = if file_type.is_symlink() {
            LeafKind::Unknown
        } else {
            LeafKind::NonSymlink
        };
        if self.record(self.matcher.matching_path_checked(path, kind)) {
            self.met.borrow_mut().folders |= file_type.is_dir()
                || (file_type.is_symlink() && self.matcher.absolute(path).is_dir());
            return true;
        }
        false
    }

    pub(crate) fn hides_any<'p>(&self, paths: impl IntoIterator<Item = &'p PathBuf>) -> bool {
        paths
            .into_iter()
            .fold(false, |hidden, path| self.hides(path) | hidden)
    }

    pub(crate) fn hides_identity(&self, dev: u64, ino: u64) -> bool {
        let Some(targets) = self.exclusions().identities.get(&Inode { dev, ino }) else {
            return false;
        };
        let mut entries = Exclusions::empty();
        entries.paths.extend(targets.iter().cloned());
        self.matcher.restore_metadata(&mut entries);
        self.record(entries)
    }

    pub(crate) fn hides_if_archived(&self, path: &Path) -> bool {
        self.matcher.within(path, StoreKind::Archive) && self.hides_archive(path)
    }

    pub(crate) fn in_antigravity_store(&self, path: &Path) -> bool {
        self.matcher.within(path, StoreKind::Antigravity)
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
        self.lists_id(key.agent, &key.id)
    }

    pub(crate) fn lists_id(&self, agent: Agent, id: &str) -> bool {
        !self.exclusions().sessions.is_empty() && self.record(self.matcher.naming(agent, id))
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

    #[test]
    fn exclusion_matcher_stays_send() {
        fn assert_send<T: Send>() {}
        assert_send::<ExclusionMatcher<'_>>();
    }

    #[test]
    fn fast_path_matches_slow_path_across_clean_dot_symlink_and_identity_paths() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let store = &roots.claude_projects;
        let project = store.join("project");
        let listed_dir = store.join("held-dir");
        let renamed_before = store.join("before");
        let outside_file = dir.path().join("outside/held.jsonl");
        let twin_file = project.join("twin.jsonl");
        let plain_file = project.join("normal.jsonl");
        let id_file = project.join("roll-SECRET.jsonl");
        for path in [
            listed_dir.join("inside.jsonl"),
            renamed_before.join("sub/moved.jsonl"),
            outside_file.clone(),
            twin_file.clone(),
            plain_file.clone(),
            id_file.clone(),
        ] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, []).unwrap();
        }
        let hard_link = project.join("hardlink.jsonl");
        fs::hard_link(&outside_file, &hard_link).unwrap();

        let listed_twin = project.join("twin.jsonl.zst");
        let exclusions = list(
            &["codex:secret"],
            &[
                listed_dir.clone(),
                renamed_before.clone(),
                outside_file.clone(),
                listed_twin.clone(),
            ],
        );
        let renamed_after = store.join("after");
        fs::rename(&renamed_before, &renamed_after).unwrap();
        let link_to_moved = dir.path().join("link-to-moved");
        symlink(renamed_after.join("sub/moved.jsonl"), &link_to_moved).unwrap();
        let dir_link = dir.path().join("dir-link");
        symlink(renamed_after.join("sub"), &dir_link).unwrap();

        let canonical_str = |path: &Path| resolved(path).display().to_string();
        let matcher = exclusions.matcher(&roots, dir.path());
        let cases: Vec<(PathBuf, Vec<String>)> = vec![
            (plain_file, vec![]),
            (id_file, vec!["codex:secret".into()]),
            (twin_file, vec![canonical_str(&listed_twin)]),
            (
                listed_dir.join("inside.jsonl"),
                vec![canonical_str(&listed_dir)],
            ),
            (
                listed_dir.join("missing.jsonl"),
                vec![canonical_str(&listed_dir)],
            ),
            (
                listed_dir.join("sub/missing.jsonl"),
                vec![canonical_str(&listed_dir)],
            ),
            (hard_link, vec![canonical_str(&outside_file)]),
            (
                renamed_after.join("sub/moved.jsonl"),
                vec![canonical_str(&renamed_before)],
            ),
            (link_to_moved, vec![canonical_str(&renamed_before)]),
            (dir_link.clone(), vec![canonical_str(&renamed_before)]),
            (
                dir_link.join("moved.jsonl"),
                vec![canonical_str(&renamed_before)],
            ),
            (project.join("missing.jsonl"), vec![]),
            (
                project.join("missing-secret.jsonl"),
                vec!["codex:secret".into()],
            ),
            (listed_twin.clone(), vec![canonical_str(&listed_twin)]),
            (dir.path().join("elsewhere/secret.jsonl"), vec![]),
            (PathBuf::from("/"), vec![]),
        ];
        for (path, expected) in &cases {
            let fast = matcher.matching_path(path);
            let slow = matcher.matching_path_slow(path);
            assert_eq!(fast, slow, "{}", path.display());
            assert_eq!(fast.entries(), *expected, "{}", path.display());
        }
    }

    #[test]
    fn fast_path_matches_slow_path_on_trailing_slashes_dots_and_empty_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let store = &roots.claude_projects;
        let project = store.join("project");
        let outside_file = dir.path().join("outside/held.jsonl");
        let secret_dir = store.join("secret-dir");
        for path in [
            outside_file.clone(),
            project.join("twin.jsonl"),
            project.join("normal.jsonl"),
            project.join("roll-SECRET.jsonl"),
            secret_dir.join("child.jsonl"),
        ] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, []).unwrap();
        }
        let hard_link = project.join("hardlink.jsonl");
        fs::hard_link(&outside_file, &hard_link).unwrap();

        let listed_twin = project.join("twin.jsonl.zst");
        let future_dir = dir.path().join("future-held");
        let exclusions = list(
            &["codex:secret"],
            &[
                outside_file.clone(),
                listed_twin.clone(),
                future_dir.clone(),
            ],
        );
        fs::create_dir_all(future_dir.join("sub")).unwrap();
        let secret_dir_link = dir.path().join("secret-dir-link");
        symlink(&secret_dir, &secret_dir_link).unwrap();
        let future_dir_link = dir.path().join("future-dir-link");
        symlink(future_dir.join("sub"), &future_dir_link).unwrap();

        let join_raw = |base: &Path, suffix: &str| {
            let mut raw = base.as_os_str().to_os_string();
            raw.push(suffix);
            PathBuf::from(raw)
        };

        let canonical_str = |path: &Path| resolved(path).display().to_string();
        let outside = canonical_str(&outside_file);
        let future = canonical_str(&future_dir);
        let twin_name = canonical_str(&listed_twin);
        let secret = "codex:secret".to_owned();
        let canonical_hard_link = resolved(&hard_link);
        let matcher = exclusions.matcher(&roots, dir.path());
        let cases: Vec<(PathBuf, Vec<String>)> = vec![
            (join_raw(&hard_link, "/"), vec![outside.clone()]),
            (join_raw(&hard_link, "/."), vec![outside.clone()]),
            (join_raw(&canonical_hard_link, "/"), vec![outside.clone()]),
            (join_raw(&canonical_hard_link, "/."), vec![outside]),
            (join_raw(&secret_dir_link, "/"), vec![secret.clone()]),
            (join_raw(&secret_dir_link, "/."), vec![secret.clone()]),
            (join_raw(&secret_dir_link, "/./"), vec![secret.clone()]),
            (join_raw(&future_dir_link, "/"), vec![future.clone()]),
            (join_raw(&future_dir_link, "/."), vec![future]),
            (project.join("../project/normal.jsonl"), vec![]),
            (
                project.join("../project/roll-SECRET.jsonl"),
                vec![secret.clone()],
            ),
            (join_raw(&project, "/./twin.jsonl"), vec![twin_name.clone()]),
            (join_raw(&project, "//twin.jsonl"), vec![twin_name]),
            (PathBuf::from("secret-dir-link/"), vec![secret]),
        ];
        for (path, expected) in &cases {
            let fast = matcher.matching_path(path);
            let slow = matcher.matching_path_slow(path);
            assert_eq!(fast, slow, "{}", path.display());
            assert_eq!(fast.entries(), *expected, "{}", path.display());
        }

        let empty_cwd_matcher = exclusions.matcher(&roots, Path::new(""));
        let relative = Path::new("missing-relative.jsonl");
        assert_eq!(
            empty_cwd_matcher.matching_path(relative),
            empty_cwd_matcher.matching_path_slow(relative)
        );
    }

    #[test]
    fn hides_known_matches_hides_with_and_without_identities() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let project = roots.claude_projects.join("project");
        let secret_dir = project.join("secret-dir");
        let open_file = project.join("open.jsonl");
        let secret_file = project.join("secret.jsonl");
        let dir_link = dir.path().join("link-to-secret");
        fs::create_dir_all(&secret_dir).unwrap();
        fs::write(&open_file, []).unwrap();
        fs::write(&secret_file, []).unwrap();
        symlink(&secret_dir, &dir_link).unwrap();

        let id_only = list(&["claude:secret"], &[]);
        assert!(id_only.identities.is_empty());
        for exclusions in [
            id_only,
            list(&["claude:secret"], std::slice::from_ref(&secret_file)),
        ] {
            let ctx = DiscoveryContext::new(roots.clone(), 1).with_exclusions(exclusions);
            for path in [&open_file, &secret_file, &secret_dir, &dir_link] {
                let guard_slow = Guard::new(&ctx).unwrap();
                let guard_fast = Guard::new(&ctx).unwrap();
                let ty = fs::symlink_metadata(path).unwrap().file_type();
                assert_eq!(
                    guard_fast.hides_known(path, ty),
                    guard_slow.hides(path),
                    "{}",
                    path.display()
                );
                assert_eq!(guard_fast.met(), guard_slow.met(), "{}", path.display());
            }
        }
    }

    #[test]
    fn within_handles_store_boundaries_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let real_parent = dir.path().join("real");
        let link_parent = dir.path().join("link");
        let archive = real_parent.join("archive");
        let outside = dir.path().join("other/archive");
        fs::create_dir_all(&archive).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&real_parent, &link_parent).unwrap();

        let mut roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        roots.archive = Some(archive.clone());
        let exclusions = list(&["codex:secret"], &[]);
        let matcher = exclusions.matcher(&roots, dir.path());

        assert!(matcher.within(&archive, StoreKind::Archive));
        assert!(matcher.within(&archive.join("a.jsonl"), StoreKind::Archive));
        assert!(matcher.within(&link_parent.join("archive"), StoreKind::Archive));
        assert!(matcher.within(&link_parent.join("archive/a.jsonl"), StoreKind::Archive));
        assert!(matcher.within(&archive.join("../archive/a.jsonl"), StoreKind::Archive));
        assert!(!matcher.within(&outside, StoreKind::Archive));
        assert!(!matcher.within(&outside.join("a.jsonl"), StoreKind::Archive));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_case_variant_leaf_and_twin_match_without_identities() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let project = roots.claude_projects.join("project");
        fs::create_dir_all(&project).unwrap();

        let listed_twin = project.join("Secret.jsonl.zst");
        let listed_unicode = project.join("caf\u{00e9}.jsonl");
        let exclusions = list(&[], &[listed_twin.clone(), listed_unicode.clone()]);
        assert!(exclusions.identities.is_empty());

        let disk_file = project.join("Secret.jsonl");
        let disk_sibling = project.join("sibling.jsonl");
        let disk_unicode = project.join("caf\u{00e9}.jsonl");
        fs::write(&disk_file, []).unwrap();
        fs::write(&disk_sibling, []).unwrap();
        fs::write(&disk_unicode, []).unwrap();

        let query_lower = project.join("secret.jsonl");
        let query_unicode = project.join("cafe\u{0301}.jsonl");
        let matcher = exclusions.matcher(&roots, dir.path());
        for path in [&query_lower, &disk_file, &disk_sibling, &query_unicode] {
            assert_eq!(
                matcher.matching_path(path),
                matcher.matching_path_slow(path),
                "{}",
                path.display()
            );
        }
        assert_eq!(
            matcher.matching_path(&query_lower).entries(),
            vec![resolved(&listed_twin).display().to_string()]
        );
        assert!(matcher.matching_path(&disk_sibling).is_empty());
        assert_eq!(
            matcher.matching_path(&query_unicode).entries(),
            vec![resolved(&listed_unicode).display().to_string()]
        );

        let ctx = DiscoveryContext::new(roots, 1).with_exclusions(exclusions);
        let guard = Guard::new(&ctx).unwrap();
        let ty = fs::symlink_metadata(&query_lower).unwrap().file_type();
        assert!(guard.hides_known(&query_lower, ty));
        assert!(!guard.hides_known(&disk_sibling, ty));
    }

    #[test]
    fn guard_refresh_paths_invalidates_cached_folder_info() {
        let dir = tempfile::tempdir().unwrap();
        let mut roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let open = dir.path().join("open");
        let held = dir.path().join("held");
        let archive = dir.path().join("archive");
        let alias = dir.path().join("alias");
        fs::create_dir_all(&open).unwrap();
        fs::create_dir_all(&held).unwrap();
        fs::create_dir_all(&archive).unwrap();
        fs::write(open.join("s.jsonl"), []).unwrap();
        fs::write(held.join("s.jsonl"), []).unwrap();
        symlink(&open, &alias).unwrap();

        roots.archive = Some(archive.clone());
        let exclusions = list(&[], std::slice::from_ref(&held));
        let ctx = DiscoveryContext::new(roots, 1).with_exclusions(exclusions.clone());
        let guard = Guard::new(&ctx).unwrap();
        assert!(!guard.hides(&alias.join("s.jsonl")));
        assert!(
            !guard
                .matcher
                .within(&alias.join("s.jsonl"), StoreKind::Archive)
        );

        fs::remove_file(&alias).unwrap();
        symlink(&held, &alias).unwrap();
        guard.refresh_paths();
        assert!(guard.hides(&alias.join("s.jsonl")));
        assert_eq!(guard.met().entries, exclusions);

        fs::remove_file(&alias).unwrap();
        symlink(&archive, &alias).unwrap();
        guard.refresh_paths();
        assert!(!guard.hides(&alias.join("s.jsonl")));
        assert!(
            guard
                .matcher
                .within(&alias.join("s.jsonl"), StoreKind::Archive)
        );
    }

    #[test]
    fn guard_hides_identity_preserves_aliases_and_identities() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.db");
        let link = dir.path().join("link.db");
        fs::write(&real, b"secret").unwrap();
        symlink(&real, &link).unwrap();
        let meta = fs::metadata(&real).unwrap();

        let exclusions = list(&[], std::slice::from_ref(&link));
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let ctx = DiscoveryContext::new(roots, 1).with_exclusions(exclusions.clone());
        let guard = Guard::new(&ctx).unwrap();
        assert!(guard.hides_identity(meta.dev(), meta.ino()));
        assert_eq!(guard.met().entries, exclusions);
    }

    #[test]
    fn repeated_shared_path_calls_reuse_cache_and_preserve_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let ag = &roots.antigravity_data;
        fs::create_dir_all(ag.join("cache")).unwrap();
        fs::create_dir_all(ag.join("conversations")).unwrap();
        fs::create_dir_all(ag.join("annotations")).unwrap();

        let shared = [
            ag.join("conversation_summaries.db"),
            ag.join("conversation_summaries.db-wal"),
            ag.join("conversation_summaries.db-shm"),
            ag.join("conversation_summaries.db-journal"),
            ag.join("history.jsonl"),
            ag.join("cache/last_conversations.json"),
        ];
        fs::write(&shared[0], b"db").unwrap();
        fs::write(&shared[4], b"{}\n").unwrap();
        fs::write(&shared[5], b"{}\n").unwrap();

        let link = dir.path().join("shared-link.db");
        symlink(&shared[0], &link).unwrap();
        let exclusions = list(&[], std::slice::from_ref(&link));
        assert!(!exclusions.aliases.is_empty());
        assert!(!exclusions.identities.is_empty());

        let matcher = exclusions.matcher(&roots, dir.path());
        let repeats = 3;
        for _ in 0..repeats {
            assert_eq!(matcher.matching_path(&shared[0]), exclusions);
            for path in &shared[1..] {
                assert!(matcher.matching_path(path).is_empty());
            }
        }
        let stats = matcher.stats.get();
        assert_eq!(stats.cache_misses, shared.len());
        assert_eq!(stats.cache_hits, (repeats - 1) * shared.len());
        assert_eq!(stats.leaf_lstat_calls, shared.len());
        let after_first = stats.total_lstat_calls;
        for path in &shared {
            let _ = matcher.matching_path(path);
        }
        assert_eq!(matcher.stats.get().total_lstat_calls, after_first);

        let ag_matcher = exclusions.matcher(&roots, dir.path());
        let session_count = 5;
        let companion_count =
            antigravity::local_paths(ag, "00000000-0000-4000-8000-000000000000").len();
        let mut pairs = Vec::with_capacity(session_count);
        for i in 0..session_count {
            let id = format!("00000000-0000-4000-8000-{i:012x}");
            let mut deps = antigravity::local_paths(ag, &id);
            deps.extend(shared.iter().cloned());
            let key = SessionKey {
                agent: Agent::Antigravity,
                id,
            };
            assert_eq!(ag_matcher.matching(&key, &deps), exclusions);
            pairs.push((key, deps));
        }
        let ag_stats = ag_matcher.stats.get();
        assert_eq!(
            ag_stats.cache_misses,
            shared.len() + session_count * companion_count
        );
        assert_eq!(
            ag_stats.cache_hits,
            (session_count - 1) * shared.len() + session_count * companion_count
        );
        let lstats_after_pass = ag_stats.total_lstat_calls;
        for (key, deps) in &pairs {
            assert_eq!(ag_matcher.matching(key, deps), exclusions);
        }
        assert_eq!(ag_matcher.stats.get().total_lstat_calls, lstats_after_pass);
    }

    #[test]
    fn guard_refresh_paths_invalidates_cached_file_symlink_and_inode() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let open = dir.path().join("open.jsonl");
        let held = dir.path().join("held.jsonl");
        let alias = dir.path().join("alias.jsonl");
        let candidate = dir.path().join("candidate.jsonl");
        let replacement = dir.path().join("replacement.jsonl");
        fs::write(&open, b"open").unwrap();
        fs::write(&held, b"held").unwrap();
        fs::write(&candidate, b"cand").unwrap();
        fs::write(&replacement, b"repl").unwrap();
        symlink(&open, &alias).unwrap();

        let exclusions = list(&[], std::slice::from_ref(&held));
        let ctx = DiscoveryContext::new(roots, 1).with_exclusions(exclusions.clone());
        let guard = Guard::new(&ctx).unwrap();

        assert!(!guard.hides(&alias));
        fs::remove_file(&alias).unwrap();
        symlink(&held, &alias).unwrap();
        guard.refresh_paths();
        assert!(guard.hides(&alias));
        assert_eq!(guard.met().entries, exclusions);

        let ty = fs::symlink_metadata(&candidate).unwrap().file_type();
        assert!(!guard.hides(&candidate));
        assert!(!guard.hides_known(&candidate, ty));
        fs::rename(&held, &candidate).unwrap();
        guard.refresh_paths();
        assert!(guard.hides(&candidate));
        assert_eq!(guard.met().entries, exclusions);
        assert!(guard.hides_known(&candidate, ty));
        assert_eq!(guard.met().entries, exclusions);

        fs::rename(&replacement, &candidate).unwrap();
        guard.refresh_paths();
        assert!(!guard.hides(&candidate));
        assert!(!guard.hides_known(&candidate, ty));
    }

    #[test]
    fn leaf_kind_cache_entries_do_not_poison_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let missing_held = dir.path().join("missing-held");
        let exclusions = list(&[], std::slice::from_ref(&missing_held));
        assert!(exclusions.identities.is_empty());

        fs::create_dir_all(&missing_held).unwrap();
        let secret = missing_held.join("secret.jsonl");
        fs::write(&secret, b"secret").unwrap();
        let link = dir.path().join("link.jsonl");
        symlink(&secret, &link).unwrap();

        let matcher = exclusions.matcher(&roots, dir.path());
        assert!(
            matcher
                .matching_path_checked(&link, LeafKind::NonSymlink)
                .is_empty()
        );
        assert_eq!(matcher.matching_path(&link), exclusions);
        assert_eq!(matcher.stats.get().cache_misses, 2);
        assert_eq!(matcher.stats.get().cache_hits, 0);

        assert!(
            matcher
                .matching_path_checked(&link, LeafKind::NonSymlink)
                .is_empty()
        );
        assert_eq!(matcher.matching_path(&link), exclusions);
        assert_eq!(matcher.stats.get().cache_misses, 2);
        assert_eq!(matcher.stats.get().cache_hits, 2);
    }

    #[test]
    fn trailing_slash_cache_entry_does_not_poison_clean_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let future_held = dir.path().join("future-held");
        let exclusions = list(&[], std::slice::from_ref(&future_held));
        assert!(exclusions.identities.is_empty());

        fs::create_dir_all(&future_held).unwrap();
        let secret = future_held.join("secret.jsonl");
        fs::write(&secret, b"secret").unwrap();
        let link = dir.path().join("file-link.jsonl");
        symlink(&secret, &link).unwrap();

        let mut with_slash = link.as_os_str().to_os_string();
        with_slash.push("/");
        let slash_path = PathBuf::from(with_slash);

        let matcher = exclusions.matcher(&roots, dir.path());
        let slash_result = matcher.matching_path(&slash_path);
        let clean_result = matcher.matching_path(&link);
        assert_eq!(clean_result, exclusions);
        assert_eq!(matcher.stats.get().cache_misses, 2);
        let uncached = exclusions.matcher(&roots, dir.path());
        assert_eq!(
            slash_result,
            uncached.compute_matching_path(&slash_path, LeafKind::Unknown)
        );
    }

    #[test]
    fn antigravity_matching_handles_live_companions_and_archive() {
        let dir = tempfile::tempdir().unwrap();
        let mut roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let archive = dir.path().join("archive");
        roots.archive = Some(archive);
        let ag = &roots.antigravity_data;
        let id = "00000000-0000-4000-8000-0000000000aa";
        let companions = antigravity::local_paths(ag, id);
        let live_db = &companions[0];
        let live_log = ag
            .join("brain")
            .join(id)
            .join(".system_generated/logs/transcript.jsonl");
        let outside_copy = dir.path().join("outside/renamed.jsonl");
        for path in [live_db, &live_log, &outside_copy] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"data").unwrap();
        }
        let db_link = dir.path().join("db-link.db");
        symlink(live_db, &db_link).unwrap();

        let exclusions = list(&[], std::slice::from_ref(&db_link));
        let matcher = exclusions.matcher(&roots, dir.path());
        let key = SessionKey {
            agent: Agent::Antigravity,
            id: id.into(),
        };
        assert_eq!(matcher.matching(&key, &[]), exclusions);
        assert_eq!(
            matcher.matching(&key, std::slice::from_ref(&live_log)),
            exclusions
        );
        assert_eq!(
            matcher.matching(&key, std::slice::from_ref(&outside_copy)),
            exclusions
        );

        let folder_exclusions = list(&[], std::slice::from_ref(&ag.join("conversations")));
        let folder_matcher = folder_exclusions.matcher(&roots, dir.path());
        assert_eq!(
            folder_matcher.matching(&key, std::slice::from_ref(&live_log)),
            folder_exclusions
        );
        assert!(
            folder_matcher
                .matching(&key, std::slice::from_ref(&outside_copy))
                .is_empty()
        );
    }

    struct DiffFixture {
        dir: tempfile::TempDir,
        roots: Roots,
        exclusions: Exclusions,
        paths: Vec<PathBuf>,
        open_file: PathBuf,
        held_file: PathBuf,
        future_dir: PathBuf,
        file_link: PathBuf,
        dir_link: PathBuf,
        id_a: &'static str,
        id_b: &'static str,
    }

    fn diff_fixture() -> DiffFixture {
        let dir = tempfile::tempdir().unwrap();
        let mut roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let archive = dir.path().join("archive");
        roots.archive = Some(archive.clone());
        let ag = &roots.antigravity_data;
        let claude = &roots.claude_projects;
        let open_dir = dir.path().join("open");
        let held_dir = dir.path().join("held");
        let future_dir = dir.path().join("future");
        let id_a = "00000000-0000-4000-8000-000000000001";
        let id_b = "00000000-0000-4000-8000-000000000002";

        let open_file = open_dir.join("a.jsonl");
        let held_file = held_dir.join("b.jsonl");
        let twin_file = claude.join("twin.jsonl");
        let id_file = claude.join("roll-SECRET.jsonl");
        let ag_log_a = ag
            .join("brain")
            .join(id_a)
            .join(".system_generated/logs/transcript.jsonl");
        let ag_log_b = ag
            .join("brain")
            .join(id_b)
            .join(".system_generated/logs/transcript.jsonl");
        let ag_db_a = antigravity::local_paths(ag, id_a).remove(0);
        let ag_db_link = dir.path().join("ag-db-link.db");
        let archived_a = archive.join(format!("{id_a}.jsonl"));
        for path in [
            &open_file,
            &held_file,
            &twin_file,
            &id_file,
            &ag_log_a,
            &ag_log_b,
            &ag_db_a,
            &archived_a,
        ] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"x").unwrap();
        }
        symlink(&ag_db_a, &ag_db_link).unwrap();
        let hard_link = claude.join("hard.jsonl");
        fs::hard_link(&held_file, &hard_link).unwrap();
        let file_link = dir.path().join("file-link.jsonl");
        symlink(&open_file, &file_link).unwrap();
        let dir_link = dir.path().join("dir-link");
        symlink(&open_dir, &dir_link).unwrap();
        let dangling = dir.path().join("dangling.jsonl");
        symlink(dir.path().join("nonexistent"), &dangling).unwrap();
        let held_link = dir.path().join("held-link.jsonl");
        symlink(&held_file, &held_link).unwrap();

        let exclusions = list(
            &["codex:secret", &format!("antigravity:{id_b}")],
            &[
                held_link,
                ag_db_link,
                claude.join("twin.jsonl.zst"),
                future_dir.clone(),
            ],
        );
        fs::create_dir_all(&future_dir).unwrap();
        let future_file = future_dir.join("c.jsonl");
        fs::write(&future_file, b"f").unwrap();

        let paths = vec![
            open_file.clone(),
            held_file.clone(),
            twin_file,
            id_file,
            ag_log_a,
            ag_log_b,
            archived_a,
            hard_link,
            file_link.clone(),
            dir_link.join("a.jsonl"),
            dangling,
            future_file,
            open_dir.join("../open/a.jsonl"),
            PathBuf::from("file-link.jsonl"),
            dir.path().join("missing.jsonl"),
        ];
        DiffFixture {
            dir,
            roots,
            exclusions,
            paths,
            open_file,
            held_file,
            future_dir,
            file_link,
            dir_link,
            id_a,
            id_b,
        }
    }

    fn assert_cached_matches_fresh(
        cached: &ExclusionMatcher<'_>,
        fx: &DiffFixture,
        keys: &[SessionKey],
        phase: &str,
    ) {
        let fresh = fx.exclusions.matcher(&fx.roots, fx.dir.path());
        for pass in 0..2 {
            for path in &fx.paths {
                assert_eq!(
                    cached.matching_path(path),
                    fresh.matching_path(path),
                    "{phase} pass {pass} path {}",
                    path.display()
                );
                let abs = cached.absolute(path);
                if fs::symlink_metadata(abs.as_ref()).is_ok_and(|m| !m.file_type().is_symlink()) {
                    assert_eq!(
                        cached.matching_path_checked(path, LeafKind::NonSymlink),
                        fresh.matching_path(path),
                        "{phase} pass {pass} nonsymlink {}",
                        path.display()
                    );
                }
                for key in keys {
                    let deps = std::slice::from_ref(path);
                    assert_eq!(
                        cached.matching(key, deps),
                        fresh.matching(key, deps),
                        "{phase} pass {pass} matching {key:?} {}",
                        path.display()
                    );
                }
            }
        }
    }

    #[test]
    fn cached_matching_matches_uncached_across_mutations() {
        let fx = diff_fixture();
        let cached = fx.exclusions.matcher(&fx.roots, fx.dir.path());
        let keys = [
            SessionKey {
                agent: Agent::Antigravity,
                id: fx.id_a.into(),
            },
            SessionKey {
                agent: Agent::Antigravity,
                id: fx.id_b.into(),
            },
            SessionKey {
                agent: Agent::Claude,
                id: "other".into(),
            },
        ];

        assert_cached_matches_fresh(&cached, &fx, &keys, "initial");

        fs::remove_file(&fx.file_link).unwrap();
        symlink(&fx.held_file, &fx.file_link).unwrap();
        cached.refresh_paths();
        assert_cached_matches_fresh(&cached, &fx, &keys, "file_symlink_swap");

        fs::remove_file(&fx.dir_link).unwrap();
        symlink(&fx.future_dir, &fx.dir_link).unwrap();
        cached.refresh_paths();
        assert_cached_matches_fresh(&cached, &fx, &keys, "dir_symlink_swap");

        fs::rename(&fx.held_file, &fx.open_file).unwrap();
        cached.refresh_paths();
        assert_cached_matches_fresh(&cached, &fx, &keys, "inode_rename");

        let no_id_exclusions = list(&[], &[fx.dir.path().join("future-no-id")]);
        assert!(no_id_exclusions.identities.is_empty());
        let no_id_cached = no_id_exclusions.matcher(&fx.roots, fx.dir.path());
        let no_id_fresh = no_id_exclusions.matcher(&fx.roots, fx.dir.path());
        assert_eq!(
            no_id_cached.matching_path_checked(&fx.open_file, LeafKind::NonSymlink),
            no_id_fresh.matching_path(&fx.open_file)
        );
    }

    #[test]
    fn missing_nested_dirs_and_archive_companions_avoid_redundant_syscalls() {
        let dir = tempfile::tempdir().unwrap();
        let mut roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let archive = dir.path().join("archive");
        fs::create_dir_all(&archive).unwrap();
        roots.archive = Some(archive.clone());
        let ag = &roots.antigravity_data;
        fs::create_dir_all(ag.join("brain")).unwrap();
        let held = dir.path().join("held");
        fs::write(&held, b"secret").unwrap();
        let listed_chat = archive.join("listed-chat");
        let listed_meta = archive.join("meta-chat/meta.json");
        let exclusions = list(
            &["codex:meta"],
            &[held, listed_chat.clone(), listed_meta.clone()],
        );
        let matcher = exclusions.matcher(&roots, dir.path());

        // Warm up live root folders so the assertion measures only the missing nested path.
        let _ = matcher.folder_info(&ag.join("brain"));
        let _ = matcher.folder_info(&archive);
        let before = matcher.stats.get();
        let deep_missing = ag.join("brain/missing-id/.system_generated/logs/transcript.jsonl");
        assert!(matcher.matching_path(&deep_missing).is_empty());
        let after_deep = matcher.stats.get();
        assert_eq!(
            after_deep.total_lstat_calls - before.total_lstat_calls,
            1,
            "only brain/missing-id should be stat'd when missing"
        );
        assert_eq!(after_deep.leaf_lstat_calls, before.leaf_lstat_calls);
        assert_eq!(
            after_deep.realpath_calls, before.realpath_calls,
            "nested missing path must not call realpath: {after_deep:?}"
        );

        let missing_archive = archive.join("plain.jsonl");
        for sub in ["conversations", "annotations", "brain"] {
            let _ = matcher.folder_info(&ag.join(sub));
        }
        let before_arch = matcher.stats.get();
        let plain_matches = matcher.archive_companions(&missing_archive);
        let after_arch = matcher.stats.get();
        assert_eq!(
            plain_matches.sessions,
            BTreeSet::from(["codex:meta".parse().unwrap()])
        );
        assert!(plain_matches.paths.is_empty());
        assert_eq!(after_arch.realpath_calls, before_arch.realpath_calls);
        assert_eq!(
            after_arch.total_lstat_calls - before_arch.total_lstat_calls,
            // brain/plain + plain.settings.json + plain folder; meta.json & store.db* skipped.
            3
        );

        assert_eq!(
            matcher
                .archive_companions(&archive.join("listed-chat.jsonl"))
                .paths,
            BTreeSet::from([resolved(&listed_chat)])
        );
        assert_eq!(
            matcher
                .archive_companions(&archive.join("meta-chat.jsonl"))
                .paths,
            BTreeSet::from([resolved(&listed_meta)])
        );

        let path_only_file = archive.join("file-chat");
        fs::write(&path_only_file, b"not-a-dir").unwrap();
        let path_only = list(&[], std::slice::from_ref(&path_only_file));
        assert!(!path_only.identities.is_empty());
        let path_only_matcher = path_only.matcher(&roots, dir.path());
        assert_eq!(
            path_only_matcher.archive_companions(&archive.join("file-chat.jsonl")),
            path_only
        );
        assert!(path_only_matcher.paths.borrow().len() <= 1);
    }

    #[test]
    fn listed_companions_cache_per_id_catch_links_inodes_and_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let ag = &roots.antigravity_data;
        fs::create_dir_all(ag.join("conversations")).unwrap();
        fs::create_dir_all(ag.join("annotations")).unwrap();
        fs::create_dir_all(ag.join("brain")).unwrap();

        let held = dir.path().join("held.db");
        fs::write(&held, b"secret").unwrap();
        let held_link = dir.path().join("held-link.db");
        symlink(&held, &held_link).unwrap();
        let held_expected = list(&[], std::slice::from_ref(&held_link));
        let late_held = dir.path().join("late-held.db");
        let missing_id = "00000000-0000-4000-8000-0000000000c1";
        let missing_transcript = ag
            .join("brain")
            .join(missing_id)
            .join(".system_generated/logs/transcript.jsonl");
        let missing_expected = list(&[], std::slice::from_ref(&missing_transcript));
        let late_expected = list(&[], std::slice::from_ref(&late_held));
        assert!(late_expected.identities.is_empty());
        let exclusions = list(&[], &[held_link, missing_transcript, late_held.clone()]);
        let matcher = exclusions.matcher(&roots, dir.path());

        // Warm up existing live directories once; checking missing companions must not call realpath.
        for sub in ["conversations", "annotations", "brain"] {
            let _ = matcher.folder_info(&ag.join(sub));
        }
        let absent_id = "00000000-0000-4000-8000-0000000000c2";
        let before_first = matcher.stats.get();
        let first = matcher.listed_companions(absent_id);
        assert!(first.is_empty());
        let after_first = matcher.stats.get();
        assert_eq!(after_first.companion_cache_misses, 1);
        assert_eq!(after_first.companion_cache_hits, 0);
        assert_eq!(after_first.realpath_calls, before_first.realpath_calls);

        assert!(matcher.listed_companions(absent_id).is_empty());
        let after_second = matcher.stats.get();
        assert_eq!(after_second.companion_cache_misses, 1);
        assert_eq!(after_second.companion_cache_hits, 1);
        assert_eq!(
            after_second.total_lstat_calls,
            after_first.total_lstat_calls
        );
        assert_eq!(after_second.realpath_calls, after_first.realpath_calls);

        assert_eq!(matcher.listed_companions(missing_id), missing_expected);
        let misses_before_matched_hit = matcher.stats.get().companion_cache_misses;
        let hits_before_matched_hit = matcher.stats.get().companion_cache_hits;
        assert_eq!(matcher.listed_companions(missing_id), missing_expected);
        assert_eq!(
            matcher.stats.get().companion_cache_misses,
            misses_before_matched_hit
        );
        assert_eq!(
            matcher.stats.get().companion_cache_hits,
            hits_before_matched_hit + 1
        );

        let db_link = ag.join("conversations").join(format!("{absent_id}.db"));
        symlink(&held, &db_link).unwrap();
        matcher.refresh_paths();
        assert_eq!(matcher.listed_companions(absent_id), held_expected);
        assert_eq!(matcher.stats.get().companion_cache_misses, 3);
        fs::remove_file(&db_link).unwrap();

        fs::write(&late_held, b"late").unwrap();
        let late_id = "00000000-0000-4000-8000-0000000000c5";
        let late_link = ag.join("conversations").join(format!("{late_id}.db"));
        symlink(&late_held, &late_link).unwrap();
        matcher.refresh_paths();
        assert_eq!(matcher.listed_companions(late_id), late_expected);

        let wal_id = "00000000-0000-4000-8000-0000000000c3";
        let wal_hardlink = ag.join("conversations").join(format!("{wal_id}.db-wal"));
        fs::hard_link(&held, &wal_hardlink).unwrap();
        matcher.refresh_paths();
        assert_eq!(matcher.listed_companions(wal_id), held_expected);

        let nested_id = "00000000-0000-4000-8000-0000000000c4";
        let nested_log = ag
            .join("brain")
            .join(nested_id)
            .join(".system_generated/logs/transcript.jsonl");
        fs::create_dir_all(nested_log.parent().unwrap()).unwrap();
        symlink(&held, &nested_log).unwrap();
        matcher.refresh_paths();
        assert_eq!(matcher.listed_companions(nested_id), held_expected);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn listed_companions_handle_macos_case_and_non_ascii_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let ag = &roots.antigravity_data;
        fs::create_dir_all(ag.join("conversations")).unwrap();
        fs::create_dir_all(ag.join("brain")).unwrap();

        let id = "00000000-0000-4000-8000-0000000000ab";
        let listed_upper = ag
            .join("brain")
            .join(id.to_ascii_uppercase())
            .join(".system_generated/logs/transcript.jsonl");
        fs::create_dir_all(listed_upper.parent().unwrap()).unwrap();
        fs::write(&listed_upper, b"{}").unwrap();
        let existing_cap = ag.join("conversations").join("CapCase.db");
        fs::write(&existing_cap, b"db").unwrap();
        let non_ascii_ancestor = dir.path().join("other/caf\u{00e9}/notes.txt");
        let missing_upper_id = "00000000-0000-4000-8000-0000000000AD";
        let missing_upper_path = ag
            .join("brain")
            .join(missing_upper_id)
            .join(".system_generated/logs/transcript.jsonl");
        let exclusions = list(
            &[],
            &[
                listed_upper.clone(),
                existing_cap.clone(),
                non_ascii_ancestor,
                missing_upper_path,
            ],
        );
        let matcher = exclusions.matcher(&roots, dir.path());
        assert_eq!(
            matcher.listed_companions(id).entries(),
            vec![resolved(&listed_upper).display().to_string()]
        );
        assert_eq!(
            matcher.listed_companions("capcase").entries(),
            vec![resolved(&existing_cap).display().to_string()]
        );
        let missing_brain_lower = ag.join("brain").join(missing_upper_id.to_ascii_lowercase());
        assert!(
            matcher
                .folder_info(&missing_brain_lower)
                .flags
                .has(FolderFlags::HAS_LISTED_DESCENDANTS)
        );
        let unrelated_brain = ag.join("brain/00000000-0000-4000-8000-0000000000ae");
        assert!(
            !matcher
                .folder_info(&unrelated_brain)
                .flags
                .has(FolderFlags::HAS_LISTED_DESCENDANTS)
        );
        let under_non_ascii = dir.path().join("other/cafe\u{0301}");
        assert!(
            matcher
                .folder_info(&under_non_ascii)
                .flags
                .has(FolderFlags::HAS_LISTED_DESCENDANTS)
        );
    }

    #[test]
    fn regular_file_and_dangling_symlink_parents_match_slow_path() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let file_parent = dir.path().join("regular");
        let held = dir.path().join("held");
        let gone_target = dir.path().join("gone-target");
        let dangling = dir.path().join("dangling");
        let dangling_moved = dir.path().join("dangling-moved");
        fs::write(&file_parent, b"file").unwrap();
        fs::write(&held, b"held").unwrap();
        fs::write(&gone_target, b"temp").unwrap();
        symlink(&gone_target, &dangling).unwrap();
        let hard = dir.path().join("hard");
        fs::hard_link(&held, &hard).unwrap();
        let exclusions = list(&[], &[file_parent.clone(), held, dangling.clone()]);
        fs::remove_file(&gone_target).unwrap();
        fs::rename(&dangling, &dangling_moved).unwrap();
        let matcher = exclusions.matcher(&roots, dir.path());
        let oracle = exclusions.matcher(&roots, dir.path());
        for path in [
            file_parent.join("child"),
            hard.join("child"),
            dangling_moved.join("child"),
        ] {
            let fast = matcher.matching_path(&path);
            let slow = oracle.matching_path_slow(&path);
            assert_eq!(fast, slow, "{}", path.display());
            assert!(!fast.is_empty(), "{}", path.display());
        }
    }

    #[test]
    fn folder_info_handles_deep_paths_iteratively() {
        let dir = tempfile::tempdir().unwrap();
        let roots = resolve_roots(dir.path(), &BTreeMap::new()).unwrap();
        let exclusions = list(&["codex:secret"], &[]);
        let matcher = exclusions.matcher(&roots, dir.path());
        let mut deep = dir.path().to_path_buf();
        for _ in 0..500 {
            deep.push("d");
        }
        deep.push("leaf.jsonl");
        assert!(matcher.matching_path(&deep).is_empty());
    }
}
