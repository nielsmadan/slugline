use crate::{Agent, Error, Result, SessionKey, sources::value::io};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Stat},
    io::Errno,
};
use serde::Deserialize;
use serde_json::error::Category;
use std::{
    io::ErrorKind::{NotADirectory, NotFound},
    path::{Component, Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u64,
    sessions: Vec<String>,
    paths: Vec<String>,
}

/// A validated list whose paths nothing has looked at yet.
pub(super) struct List {
    ids: Vec<String>,
    paths: Vec<PathBuf>,
}

/// A list resolved against the filesystem. The default excludes nothing.
#[derive(Default)]
pub(super) struct Exclusions {
    ids: Vec<String>,
    paths: Vec<PathBuf>,
    identities: Vec<Stat>,
}

/// A directory entry the list does not cover. Only [`Exclusions::admit`] makes one.
pub(super) struct Admitted(Stat);

impl Admitted {
    pub(super) const fn stat(&self) -> &Stat {
        &self.0
    }
}

pub(super) fn same_inode(a: &Stat, b: &Stat) -> bool {
    (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
}

fn invalid(detail: &str) -> Error {
    Error::InvalidArgument(format!("invalid exclusion list: {detail}"))
}

fn session_id(entry: &str) -> Option<String> {
    let key = entry.parse::<SessionKey>().ok()?;
    // Any other character marks a typo, which would exclude nothing or only part of a session.
    let plain = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    let well_formed = match key.id.split_once('/') {
        Some((id, agent)) => key.agent == Agent::Devin && plain(id) && plain(agent),
        None => plain(&key.id),
    };
    well_formed.then(|| key.id.to_ascii_lowercase())
}

fn absolute(entry: &str) -> Option<PathBuf> {
    let path = Path::new(entry);
    // Rebuilding drops a trailing slash, which would make a file look missing.
    (path.is_absolute() && !entry.contains('\0')).then(|| path.components().collect())
}

fn identify(path: &Path) -> Result<Option<Stat>> {
    match fs::stat(path) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
        Err(err) => Err(io(path, err.into())),
    }
}

// `physical` resolves the symlinks before each `..`, as the kernel would.
fn collapse(path: &Path, physical: bool) -> Result<PathBuf> {
    let mut collapsed = PathBuf::new();
    for component in path.components() {
        if component != Component::ParentDir {
            collapsed.push(component);
            continue;
        }
        if physical {
            match std::fs::canonicalize(&collapsed) {
                Ok(real) => collapsed = real,
                Err(err) if matches!(err.kind(), NotFound | NotADirectory) => (),
                Err(err) => return Err(io(&collapsed, err)),
            }
        }
        collapsed.pop();
    }
    Ok(collapsed)
}

// macOS shows the data volume's folders both at `/` and below this prefix.
fn without_data_volume(path: PathBuf) -> PathBuf {
    match path.strip_prefix("/System/Volumes/Data") {
        Ok(rest) if cfg!(target_os = "macos") => Path::new("/").join(rest),
        _ => path,
    }
}

/// The path with the symlinks in its longest existing prefix resolved.
fn canonical(path: &Path) -> Option<PathBuf> {
    path.ancestors().find_map(|ancestor| {
        let real = std::fs::canonicalize(ancestor).ok()?;
        let rest = path.strip_prefix(ancestor).ok()?;
        Some(without_data_volume(real.join(rest)))
    })
}

impl List {
    /// Reads and validates the list without looking at anything it names.
    pub(super) fn load(file: &Path) -> Result<Self> {
        let data = std::fs::read(file).map_err(|source| io(file, source))?;
        Self::parse(&data)
    }

    fn parse(data: &[u8]) -> Result<Self> {
        // serde would also accept the struct written as an array.
        if data.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
            return Err(invalid("expected a JSON object"));
        }
        // serde's own message can quote the file.
        let document: Document = serde_json::from_slice(data).map_err(|err| {
            let problem = if err.classify() == Category::Data {
                "expected only version, sessions and paths, each once and of the right type"
            } else {
                "not valid JSON"
            };
            let (line, column) = (err.line(), err.column());
            invalid(&format!("{problem} (line {line} column {column})"))
        })?;
        if document.version != 1 {
            return Err(invalid("unsupported version"));
        }
        let ids = document.sessions.iter().enumerate().map(|(index, entry)| {
            session_id(entry).ok_or_else(|| {
                invalid(&format!(
                    "sessions[{index}] is not agent:id with a known agent and an id of ASCII \
                     letters, digits, `-` and `_` (a devin id may add one `/`)"
                ))
            })
        });
        let paths = document.paths.iter().enumerate().map(|(index, entry)| {
            absolute(entry).ok_or_else(|| {
                invalid(&format!(
                    "paths[{index}] is not an absolute path without NUL"
                ))
            })
        });
        Ok(Self {
            ids: ids.collect::<Result<_>>()?,
            paths: paths.collect::<Result<_>>()?,
        })
    }

    /// Adds each listed path's file identity and other spellings. Opens nothing.
    pub(super) fn resolve(self) -> Result<Exclusions> {
        let mut paths = Vec::new();
        let mut identities = Vec::new();
        for listed in self.paths {
            let mut spellings = vec![listed];
            // The kernel rejects `..` after a missing folder, where the writer still meant the rest.
            if identify(&spellings[0])?.is_none() {
                spellings.push(collapse(&spellings[0], false)?);
                spellings.push(collapse(&spellings[0], true)?);
                spellings.dedup();
            }
            for spelling in spellings {
                identities.extend(identify(&spelling)?);
                paths.extend(canonical(&spelling));
                paths.push(spelling);
            }
        }
        Ok(Exclusions {
            ids: self.ids,
            paths,
            identities,
        })
    }
}

impl Exclusions {
    pub(super) const fn is_empty(&self) -> bool {
        self.ids.is_empty() && self.paths.is_empty()
    }

    pub(super) fn covers_name(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        self.ids.iter().any(|id| name.contains(id))
    }

    fn covers_path(&self, path: &Path) -> bool {
        self.paths.iter().any(|listed| path.starts_with(listed))
    }

    pub(super) fn covers_identity(&self, stat: &Stat) -> bool {
        self.identities
            .iter()
            .any(|listed| same_inode(listed, stat))
    }

    /// The root's other spelling, needed only when paths are listed.
    pub(super) fn real_root(&self, root: &Path) -> Option<PathBuf> {
        (!self.paths.is_empty()).then(|| canonical(root)).flatten()
    }

    /// Whether the root is a listed path or lies under one.
    pub(super) fn covers_root(&self, root: &Path) -> bool {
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
                        .any(|dir| fs::stat(dir).is_ok_and(|stat| self.covers_identity(&stat)))
            })
    }

    /// Whether a listed path covers `path` below `root`, in either spelling of the root.
    pub(super) fn covers_below(&self, path: &Path, root: &Path, real_root: Option<&Path>) -> bool {
        self.covers_path(path)
            || real_root
                .zip(path.strip_prefix(root).ok())
                .is_some_and(|(real, rest)| self.covers_path(&real.join(rest)))
    }

    /// Stats an entry without opening it. `None` is an excluded entry.
    pub(super) fn admit(
        &self,
        parent: &OwnedFd,
        name: &str,
        path: &Path,
        root: &Path,
        real_root: Option<&Path>,
    ) -> std::result::Result<Option<Admitted>, Errno> {
        let stat = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let excluded = self.covers_below(path, root, real_root)
            || self.covers_name(name)
            || self.covers_identity(&stat);
        Ok((!excluded).then_some(Admitted(stat)))
    }
}
