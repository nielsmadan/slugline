use super::{Access, Observe, UsageCode, UsageCoverage, UsageFact, UsageSource, records};
use crate::{
    Agent, ExclusionMatches,
    exclude::{Admitted, Exclusions, same_inode},
};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};

mod antigravity;

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
// Ancestors are only traversed and compared, so they open search-only; a read open of `/Users` or
// `/System` is refused in sandboxes that still allow traversing them. 0x4000_0000 is macOS O_EXEC,
// which rustix does not name; with O_DIRECTORY it is the platform's O_SEARCH.
#[cfg(target_os = "macos")]
const SEARCH: OFlags = OFlags::from_bits_retain(0x4000_0000);
#[cfg(not(target_os = "macos"))]
const SEARCH: OFlags = OFlags::RDONLY;
const ANCESTOR_FLAGS: OFlags = SEARCH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

#[derive(Clone, Copy)]
enum Layout {
    ClaudeRoot,
    ClaudeProject,
    ClaudeSession,
    ClaudeSubagents,
    ClaudeWorkflows,
    ClaudeWorkflowRun,
    ClaudeUnknownSubagents,
    CodexRoot,
    CodexLive(u8),
    CodexArchiveRoot,
    CodexArchived,
    PiRoot,
    PiProject,
    PiSubagents,
}

impl Layout {
    fn branch(self, name: &str, file_type: FileType) -> Option<Self> {
        match self {
            Self::ClaudeRoot => Some(Self::ClaudeProject),
            Self::ClaudeProject if uuid(name) => Some(Self::ClaudeSession),
            Self::ClaudeSession if name == "subagents" => Some(Self::ClaudeSubagents),
            Self::ClaudeSubagents if name == "workflows" => Some(Self::ClaudeWorkflows),
            Self::ClaudeWorkflows if directory_candidate(file_type) => {
                Some(Self::ClaudeWorkflowRun)
            }
            Self::ClaudeSubagents | Self::ClaudeWorkflowRun | Self::ClaudeUnknownSubagents
                if directory_candidate(file_type) =>
            {
                Some(Self::ClaudeUnknownSubagents)
            }
            Self::CodexRoot if codex_worker(name) => Some(Self::CodexLive(0)),
            Self::CodexArchiveRoot if codex_worker(name) => Some(Self::CodexArchived),
            Self::CodexRoot if name.len() == 4 && name.bytes().all(|b| b.is_ascii_digit()) => {
                Some(Self::CodexLive(1))
            }
            Self::CodexLive(depth @ 0..=2)
                if name.len() == if depth == 0 { 4 } else { 2 }
                    && name.bytes().all(|b| b.is_ascii_digit()) =>
            {
                Some(Self::CodexLive(depth + 1))
            }
            Self::PiRoot => Some(Self::PiProject),
            Self::PiProject if name == "subagents" => Some(Self::PiSubagents),
            _ => None,
        }
    }

    fn accepts(self, stem: &str) -> bool {
        match self {
            Self::ClaudeProject => uuid(stem),
            Self::ClaudeSubagents => stem
                .strip_prefix("agent-")
                .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit())),
            Self::ClaudeWorkflows => stem == "step",
            Self::ClaudeWorkflowRun => stem.strip_prefix("agent-").is_some_and(|id| !id.is_empty()),
            Self::CodexLive(3) | Self::CodexArchiveRoot | Self::CodexArchived => {
                stem.strip_prefix("rollout-").is_some_and(|suffix| {
                    suffix.is_ascii() && suffix.len() > 37 && uuid(&suffix[suffix.len() - 36..])
                })
            }
            Self::PiRoot | Self::PiProject | Self::PiSubagents => {
                stem.split_once('_').is_some_and(|(stamp, id)| {
                    stamp.len() >= 19
                        && stamp.as_bytes().get(10) == Some(&b'T')
                        && stamp
                            .bytes()
                            .all(|b| b.is_ascii_digit() || b"-.TZ:".contains(&b))
                        && uuid(id)
                })
            }
            _ => false,
        }
    }

    // A project folder is named after its working directory and outlives its pruned sessions.
    fn project(self, name: &str) -> bool {
        match self {
            Self::ClaudeRoot => name.starts_with('-'),
            Self::PiRoot => name.starts_with("--") && name.ends_with("--"),
            _ => false,
        }
    }

    const fn leaf(self) -> bool {
        matches!(
            self,
            Self::ClaudeProject
                | Self::ClaudeSubagents
                | Self::ClaudeWorkflows
                | Self::ClaudeWorkflowRun
                | Self::ClaudeUnknownSubagents
                | Self::CodexLive(3)
                | Self::CodexArchiveRoot
                | Self::CodexArchived
                | Self::PiRoot
                | Self::PiProject
                | Self::PiSubagents
        )
    }

    const fn subagent(self) -> bool {
        matches!(
            self,
            Self::ClaudeSubagents
                | Self::ClaudeWorkflows
                | Self::ClaudeWorkflowRun
                | Self::PiSubagents
        )
    }
}

const fn directory_candidate(file_type: FileType) -> bool {
    matches!(
        file_type,
        FileType::Directory | FileType::Unknown | FileType::Symlink
    )
}

fn codex_worker(name: &str) -> bool {
    name.strip_prefix("worker-").is_some_and(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn uuid(name: &str) -> bool {
    name.len() == 36
        && name.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

const fn directory_error(err: Errno) -> UsageCode {
    if matches!(err, Errno::LOOP | Errno::NOTDIR) {
        UsageCode::UnsafePath
    } else {
        UsageCode::SourceUnavailable
    }
}

fn open_root(path: &Path) -> Result<OwnedFd, UsageCode> {
    let components: Vec<_> = path.iter().skip(1).collect();
    let Some((last, ancestors)) = components.split_last() else {
        return fs::open("/", DIR_FLAGS, Mode::empty()).map_err(directory_error);
    };
    let mut fd = fs::open("/", ANCESTOR_FLAGS, Mode::empty()).map_err(directory_error)?;
    for component in ancestors {
        fd = fs::openat(&fd, *component, ANCESTOR_FLAGS, Mode::empty()).map_err(directory_error)?;
    }
    fs::openat(&fd, *last, DIR_FLAGS, Mode::empty()).map_err(directory_error)
}

struct Directory {
    fd: OwnedFd,
    stat: Stat,
}

impl Directory {
    fn new(fd: OwnedFd) -> Result<Self, UsageCode> {
        let stat = fs::fstat(&fd).map_err(directory_error)?;
        Ok(Self { fd, stat })
    }
}

pub(super) struct AdmittedRoot {
    root: Directory,
    ancestors: Vec<Directory>,
    real_path: Option<PathBuf>,
}

impl AdmittedRoot {
    pub(super) fn overlaps(&self, other: &Self) -> bool {
        self.contains(other) || other.contains(self)
    }

    fn contains(&self, other: &Self) -> bool {
        std::iter::once(&other.root)
            .chain(&other.ancestors)
            .any(|directory| same_inode(&self.root.stat, &directory.stat))
    }
}

pub(super) fn metadata_staging(
    temp: &Path,
    roots: &[Option<AdmittedRoot>],
    excluded: &Exclusions,
) -> Result<PathBuf, UsageCode> {
    let destination = temp
        .canonicalize()
        .map_err(|_| UsageCode::SourceUnavailable)?;
    if excluded.covers_root(temp) {
        return Err(UsageCode::UnsafePath);
    }
    for ancestor in destination.ancestors() {
        let stat = fs::stat(ancestor).map_err(directory_error)?;
        if roots
            .iter()
            .flatten()
            .any(|root| same_inode(&root.root.stat, &stat))
        {
            return Err(UsageCode::UnsafePath);
        }
    }
    Ok(destination)
}

pub(super) fn prepare(
    path: &Path,
    excluded: &Exclusions,
    matches: &mut ExclusionMatches,
    observe: &mut Observe<'_>,
) -> Result<AdmittedRoot, UsageCode> {
    if excluded.match_root(path, matches) {
        return Err(UsageCode::Excluded);
    }
    observe(Access::OpenRoot, path);
    let root = Directory::new(open_root(path)?)?;
    let mut ancestors = Vec::new();
    loop {
        let child = ancestors.last().unwrap_or(&root);
        let parent = Directory::new(
            fs::openat(&child.fd, "..", ANCESTOR_FLAGS, Mode::empty()).map_err(directory_error)?,
        )?;
        if same_inode(&child.stat, &parent.stat) {
            break;
        }
        ancestors.push(parent);
    }
    // A listed folder can take the root's place between the check above and the open.
    let mut matched_root = false;
    for directory in std::iter::once(&root).chain(&ancestors) {
        matched_root |= excluded.match_identity(&directory.stat, true, matches);
    }
    if matched_root {
        return Err(UsageCode::Excluded);
    }
    Ok(AdmittedRoot {
        root,
        ancestors,
        real_path: excluded.real_root(path),
    })
}

fn open_file(
    parent: &OwnedFd,
    name: &str,
    entry: &Admitted,
    path: &Path,
    observe: &mut Observe<'_>,
) -> Result<(File, Stat), UsageCode> {
    let before = entry.stat();
    if before.st_nlink != 1 || FileType::from_raw_mode(before.st_mode) != FileType::RegularFile {
        return Err(UsageCode::UnsafePath);
    }
    observe(Access::OpenContent, path);
    let fd = fs::openat(parent, name, FILE_FLAGS, Mode::empty()).map_err(directory_error)?;
    let stat = fs::fstat(&fd).map_err(directory_error)?;
    if !same_inode(before, &stat)
        || stat.st_nlink != 1
        || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
    {
        return Err(UsageCode::UnsafePath);
    }
    Ok((File::from(fd), stat))
}

fn open_directory(
    parent: &OwnedFd,
    name: &str,
    expected: &Admitted,
    path: &Path,
    observe: &mut Observe<'_>,
) -> Result<(OwnedFd, Stat), UsageCode> {
    observe(Access::OpenDirectory, path);
    let fd = fs::openat(parent, name, DIR_FLAGS, Mode::empty()).map_err(directory_error)?;
    let stat = fs::fstat(&fd).map_err(directory_error)?;
    if !same_inode(expected.stat(), &stat) {
        return Err(UsageCode::UnsafePath);
    }
    Ok((fd, stat))
}

fn sample_prefix(file: &File, size: u64) -> io::Result<Vec<u8>> {
    const SAMPLE_BYTES: u64 = 4096;
    let head = size.min(SAMPLE_BYTES) as usize;
    let tail = (size - head as u64).min(SAMPLE_BYTES) as usize;
    let mut sample = vec![0; head + tail];
    let (first, last) = sample.split_at_mut(head);
    file.read_exact_at(first, 0)?;
    file.read_exact_at(last, size - tail as u64)?;
    Ok(sample)
}

const fn same_timestamps(before: &Stat, after: &Stat) -> bool {
    before.st_mtime == after.st_mtime
        && before.st_mtime_nsec == after.st_mtime_nsec
        && before.st_ctime == after.st_ctime
        && before.st_ctime_nsec == after.st_ctime_nsec
}

struct Walk<'a, 'observer> {
    agent: Agent,
    coverage: &'a mut UsageCoverage,
    facts: &'a mut Vec<UsageFact>,
    observe: &'a mut Observe<'observer>,
    excluded: &'a Exclusions,
    matches: &'a mut ExclusionMatches,
    root: &'a Path,
    real_root: Option<PathBuf>,
    staging: Option<Result<PathBuf, UsageCode>>,
    listed: bool,
    recognized: bool,
}

impl Walk<'_, '_> {
    fn note(&mut self, code: UsageCode, path: &Path) {
        self.coverage.note(code, Some(path), None, None);
    }

    /// `None` is an excluded entry, already noted. Opening one takes the `Admitted` this returns.
    fn inspect(
        &mut self,
        parent: &OwnedFd,
        name: &str,
        path: &Path,
    ) -> Result<Option<Admitted>, Errno> {
        let real_root = self.real_root.as_deref();
        let entry = self
            .excluded
            .admit(parent, name, path, self.root, real_root, self.matches)?;
        if entry.is_none() {
            self.note(UsageCode::Excluded, path);
        }
        Ok(entry)
    }

    fn open_dir(
        &mut self,
        parent: &OwnedFd,
        name: &str,
        expected: &Admitted,
        path: &Path,
    ) -> Option<(OwnedFd, Stat)> {
        match open_directory(parent, name, expected, path, self.observe) {
            Ok(opened) => return Some(opened),
            Err(code) => self.note(code, path),
        }
        None
    }

    fn file(
        &mut self,
        parent: &OwnedFd,
        name: &str,
        expected: &Admitted,
        path: &Path,
        layout: Layout,
    ) {
        self.read_file(parent, name, expected, path, layout.subagent(), None);
    }

    fn read_file(
        &mut self,
        parent: &OwnedFd,
        name: &str,
        expected: &Admitted,
        path: &Path,
        subagent_dir: bool,
        session_id: Option<&str>,
    ) {
        let (file, before) = match open_file(parent, name, expected, path, self.observe) {
            Ok(opened) => opened,
            Err(code) => return self.note(code, path),
        };
        let Ok(size) = u64::try_from(before.st_size) else {
            return self.note(UsageCode::SourceUnavailable, path);
        };
        let sample = match sample_prefix(&file, size) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return self.note(UsageCode::SourceChanged, path);
            }
            Err(_) => return self.note(UsageCode::SourceUnavailable, path),
        };
        #[cfg(test)]
        (self.observe)(Access::FileOpened, path);
        let diagnostics_before = self.coverage.diagnostics.len();
        let observations = records::read(
            (&file).take(size),
            self.agent,
            path,
            subagent_dir,
            session_id,
            self.coverage,
        );
        let retained = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|after| {
            same_inode(&before, &after)
                && after.st_nlink == 1
                && match after.st_size.cmp(&before.st_size) {
                    std::cmp::Ordering::Less => false,
                    std::cmp::Ordering::Equal => same_timestamps(&before, &after),
                    std::cmp::Ordering::Greater => {
                        sample_prefix(&file, size).is_ok_and(|current| current == sample)
                    }
                }
        });
        if retained {
            self.facts.extend(observations);
        } else {
            self.coverage.diagnostics.truncate(diagnostics_before);
            self.note(UsageCode::SourceChanged, path);
        }
    }

    fn entry(
        &mut self,
        fd: &OwnedFd,
        base: &Stat,
        path: &Path,
        layout: Layout,
        name: &str,
        file_type: FileType,
    ) {
        self.listed = true;
        if matches!(layout, Layout::ClaudeWorkflowRun) && name == "journal.jsonl" {
            return;
        }
        let child_path = path.join(name);
        let plain = name.strip_suffix(".jsonl");
        let compressed = name.strip_suffix(".jsonl.zst");
        let branch = layout.branch(name, file_type);
        let supported = plain.is_some_and(|stem| layout.accepts(stem));
        let unsupported = layout.leaf() && (compressed.is_some() || plain.is_some() && !supported);
        self.recognized |= supported || layout.project(name);
        if !supported && !unsupported && branch.is_none() {
            return;
        }
        let admitted = match self.inspect(fd, name, &child_path) {
            Ok(Some(admitted)) => admitted,
            // An excluded child of the root may be a whole project, so the root is not judged.
            Ok(None) => {
                self.recognized |= path == self.root;
                return;
            }
            Err(err) => return self.note(directory_error(err), &child_path),
        };
        let stat = admitted.stat();
        if unsupported {
            return self.note(UsageCode::UnsupportedFormat, &child_path);
        }
        if stat.st_dev != base.st_dev || FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
        {
            return self.note(UsageCode::UnsafePath, &child_path);
        }
        if supported {
            self.file(fd, name, &admitted, &child_path, layout);
        } else if let Some(next) = branch
            && FileType::from_raw_mode(stat.st_mode) == FileType::Directory
            && let Some((fd, stat)) = self.open_dir(fd, name, &admitted, &child_path)
        {
            self.dir(&fd, &stat, &child_path, next);
        }
    }

    fn dir(&mut self, fd: &OwnedFd, base: &Stat, path: &Path, layout: Layout) {
        (self.observe)(Access::Discover, path);
        let Ok(entries) = Dir::read_from(fd) else {
            return self.note(UsageCode::SourceUnavailable, path);
        };
        let mut names = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => match entry.file_name().to_str() {
                    Ok(name) if !name.starts_with('.') => {
                        names.push((name.to_owned(), entry.file_type()));
                    }
                    Ok(_) => (),
                    Err(_) => self.note(UsageCode::UnsafePath, path),
                },
                Err(_) => self.note(UsageCode::SourceUnavailable, path),
            }
        }
        names.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        for (name, file_type) in names {
            self.entry(fd, base, path, layout, &name, file_type);
        }
    }

    fn project_store(&mut self, fd: &OwnedFd, base: &Stat, root: &Path, layout: Layout) {
        self.dir(fd, base, root, layout);
        let unseen = self
            .coverage
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == UsageCode::SourceUnavailable);
        if self.listed && !self.recognized && !unseen {
            self.note(UsageCode::SourceUnavailable, root);
        }
    }

    fn codex_store(&mut self, fd: &OwnedFd, base: &Stat, root: &Path, name: &str, layout: Layout) {
        let path = root.join(name);
        let optional = matches!(layout, Layout::CodexArchiveRoot);
        if let Some((fd, stat)) = self.open_subdir(fd, base, name, &path, optional) {
            self.dir(&fd, &stat, &path, layout);
        }
    }

    fn admit_subdir(
        &mut self,
        parent: &OwnedFd,
        base: &Stat,
        name: &str,
        path: &Path,
        optional: bool,
    ) -> Option<Admitted> {
        let admitted = match self.inspect(parent, name, path) {
            Ok(Some(admitted)) => admitted,
            Ok(None) => return None,
            Err(Errno::NOENT) if optional => return None,
            Err(err) => {
                self.note(directory_error(err), path);
                return None;
            }
        };
        let expected = admitted.stat();
        if expected.st_dev != base.st_dev
            || FileType::from_raw_mode(expected.st_mode) != FileType::Directory
        {
            self.note(UsageCode::UnsafePath, path);
            return None;
        }
        Some(admitted)
    }

    fn open_subdir(
        &mut self,
        parent: &OwnedFd,
        base: &Stat,
        name: &str,
        path: &Path,
        optional: bool,
    ) -> Option<(OwnedFd, Stat)> {
        let admitted = self.admit_subdir(parent, base, name, path, optional)?;
        self.open_dir(parent, name, &admitted, path)
    }

    fn unknown_log(&mut self, logs_fd: &OwnedFd, logs_path: &Path, name: &str) {
        let known = matches!(name, "transcript_full.jsonl" | "transcript.jsonl");
        if known || !(name.strip_suffix(".jsonl").is_some() || name.ends_with(".jsonl.zst")) {
            return;
        }
        let path = logs_path.join(name);
        match self.inspect(logs_fd, name, &path) {
            Ok(Some(_)) => self.note(UsageCode::UnsupportedFormat, &path),
            Ok(None) => (),
            Err(err) => self.note(directory_error(err), &path),
        }
    }

    fn antigravity_store(&mut self, fd: &OwnedFd, base: &Stat, root: &Path) {
        let brain_path = root.join("brain");
        let Some((brain_fd, brain_stat)) = self.open_subdir(fd, base, "brain", &brain_path, false)
        else {
            return;
        };
        (self.observe)(Access::Discover, &brain_path);
        let Ok(entries) = Dir::read_from(&brain_fd) else {
            return self.note(UsageCode::SourceUnavailable, &brain_path);
        };
        let mut names = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => match entry.file_name().to_str() {
                    Ok(name) if !name.starts_with('.') => names.push(name.to_owned()),
                    Ok(_) => (),
                    Err(_) => self.note(UsageCode::UnsafePath, &brain_path),
                },
                Err(_) => self.note(UsageCode::SourceUnavailable, &brain_path),
            }
        }
        names.sort_unstable();
        let mut metadata = None;
        for id in names {
            if !uuid(&id) {
                continue;
            }
            let session_path = brain_path.join(&id);
            let Some(admitted) =
                self.admit_subdir(&brain_fd, &brain_stat, &id, &session_path, true)
            else {
                continue;
            };
            let lineage = if self.excluded.is_empty() {
                None
            } else {
                let metadata =
                    metadata.get_or_insert_with(|| antigravity::Metadata::new(self, fd, base));
                let Some(lineage) = metadata.visible(self, &id) else {
                    continue;
                };
                Some(lineage)
            };
            let Some((session_fd, session_stat)) =
                self.open_dir(&brain_fd, &id, &admitted, &session_path)
            else {
                continue;
            };
            let start = self.facts.len();
            self.antigravity_logs(&session_fd, &session_stat, &session_path, &id);
            if self.facts.len() == start {
                continue;
            }
            let lineage = lineage.unwrap_or_else(|| {
                metadata
                    .get_or_insert_with(|| antigravity::Metadata::new(self, fd, base))
                    .visible(self, &id)
                    .unwrap_or_default()
            });
            let key = |id| crate::SessionKey {
                agent: Agent::Antigravity,
                id,
            };
            let parent = lineage.parent.map(key);
            let root_session = lineage.root.map(key);
            for fact in &mut self.facts[start..] {
                fact.parent.clone_from(&parent);
                fact.root_session.clone_from(&root_session);
            }
        }
    }

    fn antigravity_logs(
        &mut self,
        session_fd: &OwnedFd,
        session_stat: &Stat,
        session_path: &Path,
        id: &str,
    ) {
        (self.observe)(Access::Discover, session_path);
        let sysgen_path = session_path.join(".system_generated");
        let Some((sysgen_fd, sysgen_stat)) = self.open_subdir(
            session_fd,
            session_stat,
            ".system_generated",
            &sysgen_path,
            true,
        ) else {
            return;
        };
        (self.observe)(Access::Discover, &sysgen_path);
        let logs_path = sysgen_path.join("logs");
        let Some((logs_fd, logs_stat)) =
            self.open_subdir(&sysgen_fd, &sysgen_stat, "logs", &logs_path, true)
        else {
            return;
        };
        (self.observe)(Access::Discover, &logs_path);
        match Dir::read_from(&logs_fd) {
            Ok(log_entries) => {
                let mut log_names = Vec::new();
                for entry in log_entries {
                    match entry {
                        Ok(entry) => match entry.file_name().to_str() {
                            Ok(name) if !name.starts_with('.') => {
                                log_names.push(name.to_owned());
                            }
                            Ok(_) => (),
                            Err(_) => self.note(UsageCode::UnsafePath, &logs_path),
                        },
                        Err(_) => self.note(UsageCode::SourceUnavailable, &logs_path),
                    }
                }
                log_names.sort_unstable();
                for name in log_names {
                    self.unknown_log(&logs_fd, &logs_path, &name);
                }
            }
            Err(_) => self.note(UsageCode::SourceUnavailable, &logs_path),
        }
        self.transcript(&logs_fd, &logs_stat, &logs_path, id);
    }

    fn transcript(&mut self, logs_fd: &OwnedFd, logs_stat: &Stat, logs_path: &Path, id: &str) {
        for filename in ["transcript_full.jsonl", "transcript.jsonl"] {
            let file_path = logs_path.join(filename);
            match self.inspect(logs_fd, filename, &file_path) {
                Ok(None) => break,
                Ok(Some(admitted)) => {
                    let stat = admitted.stat();
                    if stat.st_dev != logs_stat.st_dev
                        || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                    {
                        self.note(UsageCode::UnsafePath, &file_path);
                    } else {
                        self.read_file(logs_fd, filename, &admitted, &file_path, false, Some(id));
                    }
                    break;
                }
                // A listed transcript that is gone still rules out the other one.
                Err(Errno::NOENT)
                    if filename == "transcript_full.jsonl"
                        && self.excluded.match_below(
                            &file_path,
                            self.root,
                            self.real_root.as_deref(),
                            self.matches,
                        ) =>
                {
                    self.note(UsageCode::Excluded, &file_path);
                    break;
                }
                Err(Errno::NOENT) => {}
                Err(err) => {
                    self.note(directory_error(err), &file_path);
                    break;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn read(
    input: &UsageSource,
    admitted: &AdmittedRoot,
    roots: &[Option<AdmittedRoot>],
    excluded: &Exclusions,
    matches: &mut ExclusionMatches,
    coverage: &mut UsageCoverage,
    facts: &mut Vec<UsageFact>,
    observe: &mut Observe<'_>,
) {
    let mut walk = Walk {
        agent: input.agent,
        coverage,
        facts,
        observe,
        excluded,
        matches,
        root: &input.root,
        real_root: admitted.real_path.clone(),
        staging: (input.agent == Agent::Antigravity)
            .then(|| metadata_staging(&std::env::temp_dir(), roots, excluded)),
        listed: false,
        recognized: false,
    };
    let root = &input.root;
    let Directory { fd, stat } = &admitted.root;
    match input.agent {
        Agent::Antigravity => walk.antigravity_store(fd, stat, root),
        Agent::Claude => walk.project_store(fd, stat, root, Layout::ClaudeRoot),
        Agent::Pi => walk.project_store(fd, stat, root, Layout::PiRoot),
        Agent::Codex => {
            walk.codex_store(fd, stat, root, "sessions", Layout::CodexRoot);
            walk.codex_store(
                fd,
                stat,
                root,
                "archived_sessions",
                Layout::CodexArchiveRoot,
            );
        }
        _ => walk.note(UsageCode::UnsupportedHarness, root),
    }
}
