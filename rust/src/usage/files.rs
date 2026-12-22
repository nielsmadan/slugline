use super::{Access, Observe, UsageCode, UsageCoverage, UsageFact, UsageSource, records};
use crate::Agent;
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use std::{fs::File, path::Path};

const DIR_FLAGS: OFlags = OFlags::RDONLY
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
    CodexLive(u8),
    CodexArchived,
    PiRoot,
    PiProject,
    PiSubagents,
}

impl Layout {
    fn branch(self, name: &str) -> Option<Self> {
        match self {
            Self::ClaudeRoot => Some(Self::ClaudeProject),
            Self::ClaudeProject if uuid(name) => Some(Self::ClaudeSession),
            Self::ClaudeSession if name == "subagents" => Some(Self::ClaudeSubagents),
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
            Self::CodexLive(3) | Self::CodexArchived => {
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

    const fn leaf(self) -> bool {
        matches!(
            self,
            Self::ClaudeProject
                | Self::ClaudeSubagents
                | Self::CodexLive(3)
                | Self::CodexArchived
                | Self::PiRoot
                | Self::PiProject
                | Self::PiSubagents
        )
    }

    const fn subagent(self) -> bool {
        matches!(self, Self::ClaudeSubagents)
    }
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
    let mut fd = fs::open("/", DIR_FLAGS, Mode::empty()).map_err(directory_error)?;
    for component in path.iter().skip(1) {
        fd = fs::openat(&fd, component, DIR_FLAGS, Mode::empty()).map_err(directory_error)?;
    }
    Ok(fd)
}

fn same_inode(a: &Stat, b: &Stat) -> bool {
    (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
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

pub(super) fn prepare(path: &Path, observe: &mut Observe<'_>) -> Result<AdmittedRoot, UsageCode> {
    observe(Access::OpenRoot, path);
    let root = Directory::new(open_root(path)?)?;
    let mut ancestors = Vec::new();
    loop {
        let child = ancestors.last().unwrap_or(&root);
        let parent = Directory::new(
            fs::openat(&child.fd, "..", DIR_FLAGS, Mode::empty()).map_err(directory_error)?,
        )?;
        if same_inode(&child.stat, &parent.stat) {
            break;
        }
        ancestors.push(parent);
    }
    Ok(AdmittedRoot { root, ancestors })
}

fn open_file(
    parent: &OwnedFd,
    name: &str,
    before: &Stat,
    path: &Path,
    observe: &mut Observe<'_>,
) -> Result<(File, Stat), UsageCode> {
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

struct Walk<'a, 'observer> {
    agent: Agent,
    coverage: &'a mut UsageCoverage,
    facts: &'a mut Vec<UsageFact>,
    observe: &'a mut Observe<'observer>,
}

impl Walk<'_, '_> {
    fn note(&mut self, code: UsageCode, path: &Path) {
        self.coverage.note(code, Some(path), None);
    }

    fn child(
        &mut self,
        parent: &OwnedFd,
        expected: &Stat,
        name: &str,
        path: &Path,
        layout: Layout,
    ) {
        let result = fs::openat(parent, name, DIR_FLAGS, Mode::empty()).and_then(|fd| {
            let stat = fs::fstat(&fd)?;
            Ok((fd, stat))
        });
        match result {
            Ok((fd, stat)) if same_inode(expected, &stat) => self.dir(&fd, &stat, path, layout),
            Ok(_) => self.note(UsageCode::UnsafePath, path),
            Err(err) => self.note(directory_error(err), path),
        }
    }

    fn file(&mut self, parent: &OwnedFd, name: &str, expected: &Stat, path: &Path, layout: Layout) {
        self.read_file(parent, name, expected, path, layout.subagent(), None);
    }

    fn read_file(
        &mut self,
        parent: &OwnedFd,
        name: &str,
        expected: &Stat,
        path: &Path,
        claude_subagent: bool,
        session_id: Option<&str>,
    ) {
        let (file, before) = match open_file(parent, name, expected, path, self.observe) {
            Ok(opened) => opened,
            Err(code) => return self.note(code, path),
        };
        let observations = records::read(
            &file,
            self.agent,
            path,
            claude_subagent,
            session_id,
            self.coverage,
        );
        let unchanged = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|after| {
            same_inode(&before, &after)
                && after.st_nlink == 1
                && (
                    before.st_size,
                    before.st_mtime,
                    before.st_mtime_nsec,
                    before.st_ctime,
                    before.st_ctime_nsec,
                ) == (
                    after.st_size,
                    after.st_mtime,
                    after.st_mtime_nsec,
                    after.st_ctime,
                    after.st_ctime_nsec,
                )
        });
        if unchanged {
            self.facts.extend(observations);
        } else {
            self.note(UsageCode::SourceChanged, path);
        }
    }

    fn entry(&mut self, fd: &OwnedFd, base: &Stat, path: &Path, layout: Layout, name: &str) {
        let child_path = path.join(name);
        let plain = name.strip_suffix(".jsonl");
        let compressed = name.strip_suffix(".jsonl.zst");
        let branch = layout.branch(name);
        let supported = plain.is_some_and(|stem| layout.accepts(stem));
        if layout.leaf() && (compressed.is_some() || plain.is_some() && !supported) {
            return self.note(UsageCode::UnsupportedFormat, &child_path);
        }
        if !supported && branch.is_none() {
            return;
        }
        let stat = match fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(err) => return self.note(directory_error(err), &child_path),
        };
        if stat.st_dev != base.st_dev || FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
        {
            return self.note(UsageCode::UnsafePath, &child_path);
        }
        if supported {
            self.file(fd, name, &stat, &child_path, layout);
        } else if let Some(next) = branch
            && FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        {
            self.child(fd, &stat, name, &child_path, next);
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
                    Ok(name) if !name.starts_with('.') => names.push(name.to_owned()),
                    Ok(_) => (),
                    Err(_) => self.note(UsageCode::UnsafePath, path),
                },
                Err(_) => self.note(UsageCode::SourceUnavailable, path),
            }
        }
        names.sort_unstable();
        for name in names {
            self.entry(fd, base, path, layout, &name);
        }
    }

    fn codex_store(&mut self, fd: &OwnedFd, base: &Stat, root: &Path, name: &str, layout: Layout) {
        let path = root.join(name);
        match fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if stat.st_dev == base.st_dev => self.child(fd, &stat, name, &path, layout),
            Ok(_) => self.note(UsageCode::UnsafePath, &path),
            Err(Errno::NOENT) if matches!(layout, Layout::CodexArchived) => (),
            Err(err) => self.note(directory_error(err), &path),
        }
    }

    fn open_subdir(
        &mut self,
        parent: &OwnedFd,
        base: &Stat,
        name: &str,
        path: &Path,
        optional: bool,
    ) -> Option<(OwnedFd, Stat)> {
        let expected = match fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) if optional => return None,
            Err(err) => {
                self.note(directory_error(err), path);
                return None;
            }
        };
        if expected.st_dev != base.st_dev
            || FileType::from_raw_mode(expected.st_mode) != FileType::Directory
        {
            self.note(UsageCode::UnsafePath, path);
            return None;
        }
        match fs::openat(parent, name, DIR_FLAGS, Mode::empty()).and_then(|fd| {
            let stat = fs::fstat(&fd)?;
            Ok((fd, stat))
        }) {
            Ok((fd, stat)) if same_inode(&expected, &stat) => Some((fd, stat)),
            Ok(_) => {
                self.note(UsageCode::UnsafePath, path);
                None
            }
            Err(err) => {
                self.note(directory_error(err), path);
                None
            }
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
        for id in names {
            if !uuid(&id) {
                continue;
            }
            let session_path = brain_path.join(&id);
            let Some((session_fd, session_stat)) =
                self.open_subdir(&brain_fd, &brain_stat, &id, &session_path, true)
            else {
                continue;
            };
            (self.observe)(Access::Discover, &session_path);
            let sysgen_path = session_path.join(".system_generated");
            let Some((sysgen_fd, sysgen_stat)) = self.open_subdir(
                &session_fd,
                &session_stat,
                ".system_generated",
                &sysgen_path,
                true,
            ) else {
                continue;
            };
            (self.observe)(Access::Discover, &sysgen_path);
            let logs_path = sysgen_path.join("logs");
            let Some((logs_fd, logs_stat)) =
                self.open_subdir(&sysgen_fd, &sysgen_stat, "logs", &logs_path, true)
            else {
                continue;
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
                        let known =
                            matches!(name.as_str(), "transcript_full.jsonl" | "transcript.jsonl");
                        if !known
                            && (name.strip_suffix(".jsonl").is_some()
                                || name.strip_suffix(".jsonl.zst").is_some())
                        {
                            self.note(UsageCode::UnsupportedFormat, &logs_path.join(&name));
                        }
                    }
                }
                Err(_) => self.note(UsageCode::SourceUnavailable, &logs_path),
            }
            for filename in ["transcript_full.jsonl", "transcript.jsonl"] {
                let file_path = logs_path.join(filename);
                match fs::statat(&logs_fd, filename, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(stat) => {
                        if stat.st_dev != logs_stat.st_dev
                            || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                        {
                            self.note(UsageCode::UnsafePath, &file_path);
                        } else {
                            self.read_file(&logs_fd, filename, &stat, &file_path, false, Some(&id));
                        }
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
}

pub(super) fn read(
    input: &UsageSource,
    admitted: AdmittedRoot,
    coverage: &mut UsageCoverage,
    facts: &mut Vec<UsageFact>,
    observe: &mut Observe<'_>,
) {
    let mut walk = Walk {
        agent: input.agent,
        coverage,
        facts,
        observe,
    };
    let root = &input.root;
    let Directory { fd, stat } = admitted.root;
    match input.agent {
        Agent::Antigravity => walk.antigravity_store(&fd, &stat, root),
        Agent::Claude => walk.dir(&fd, &stat, root, Layout::ClaudeRoot),
        Agent::Pi => walk.dir(&fd, &stat, root, Layout::PiRoot),
        Agent::Codex => {
            walk.codex_store(&fd, &stat, root, "sessions", Layout::CodexLive(0));
            walk.codex_store(&fd, &stat, root, "archived_sessions", Layout::CodexArchived);
        }
        _ => walk.note(UsageCode::UnsupportedHarness, root),
    }
}
