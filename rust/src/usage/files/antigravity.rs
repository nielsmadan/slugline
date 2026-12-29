use super::{
    Admitted, AtFlags, Errno, FileType, OwnedFd, Path, PathBuf, Stat, UsageCode, Walk,
    directory_error, fs, open_directory, open_file, same_inode, same_timestamps,
};
use crate::{
    ExclusionMatches,
    sources::{
        PrivateSnapshot,
        antigravity::{IndexedParents, Lineage, indexed_parents, visible_lineage},
        sqlite,
    },
};
use std::{cell::RefCell, collections::BTreeMap};

#[derive(Clone)]
struct Failure {
    code: UsageCode,
    path: PathBuf,
}

type Read<T> = Result<T, Failure>;

fn failure(path: &Path) -> impl Fn(UsageCode) -> Failure {
    |code| Failure {
        code,
        path: path.to_path_buf(),
    }
}

fn name(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .expect("Antigravity metadata name")
}

fn unchanged(parent: &OwnedFd, path: &Path, admitted: Option<&Admitted>) -> bool {
    match (
        fs::statat(parent, name(path), AtFlags::SYMLINK_NOFOLLOW),
        admitted,
    ) {
        (Err(Errno::NOENT), None) => true,
        (Ok(after), Some(entry)) => {
            let before = entry.stat();
            same_inode(before, &after)
                && before.st_nlink == after.st_nlink
                && before.st_size == after.st_size
                && same_timestamps(before, &after)
        }
        _ => false,
    }
}

impl Walk<'_, '_> {
    fn admit_metadata(
        &mut self,
        parent: &OwnedFd,
        base: &Stat,
        path: &Path,
    ) -> Read<Option<Admitted>> {
        let admitted = match self.excluded.admit(
            parent,
            name(path),
            path,
            self.root,
            self.real_root.as_deref(),
            self.matches,
        ) {
            Ok(Some(entry)) => entry,
            Ok(None) => return Err(failure(path)(UsageCode::Excluded)),
            Err(Errno::NOENT) => return Ok(None),
            Err(err) => return Err(failure(path)(directory_error(err))),
        };
        let stat = admitted.stat();
        if stat.st_dev != base.st_dev || FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
        {
            return Err(failure(path)(UsageCode::UnsafePath));
        }
        Ok(Some(admitted))
    }

    fn metadata_snapshot(
        &mut self,
        parent: &OwnedFd,
        base: &Stat,
        database: &Path,
    ) -> Read<Option<PrivateSnapshot>> {
        let paths = sqlite::dependencies(database);
        let Some(main) = self.admit_metadata(parent, base, database)? else {
            return Ok(None);
        };
        let mut entries = vec![Some(main)];
        for path in &paths[1..] {
            entries.push(self.admit_metadata(parent, base, path)?);
        }
        for (path, entry) in paths.iter().zip(&entries) {
            if let Some(entry) = entry {
                let stat = entry.stat();
                if stat.st_nlink != 1
                    || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                {
                    return Err(failure(path)(UsageCode::UnsafePath));
                }
            }
        }
        if entries[3]
            .as_ref()
            .is_some_and(|journal| journal.stat().st_size != 0)
        {
            return Err(failure(&paths[3])(UsageCode::SourceUnavailable));
        }
        let destination = self
            .staging
            .as_ref()
            .ok_or_else(|| failure(database)(UsageCode::SourceUnavailable))?
            .as_ref()
            .map_err(|code| failure(database)(*code))?;
        let directory = tempfile::tempdir_in(destination)
            .map_err(|_| failure(database)(UsageCode::SourceUnavailable))?;
        let snapshot = sqlite::private_snapshot(directory)
            .map_err(|_| failure(database)(UsageCode::SourceUnavailable))?;
        let targets = sqlite::dependencies(&snapshot.database);
        for ((path, entry), target) in paths.iter().zip(&entries).zip(&targets).take(2) {
            if let Some(entry) = entry {
                let (file, before) = open_file(parent, name(path), entry, path, self.observe)
                    .map_err(failure(path))?;
                #[cfg(test)]
                (self.observe)(super::Access::FileOpened, path);
                let length = u64::try_from(before.st_size)
                    .map_err(|_| failure(path)(UsageCode::SourceUnavailable))?;
                sqlite::copy_captured(path, Some(&file), target, length).map_err(|error| {
                    failure(path)(match error {
                        crate::Error::InvalidArgument(_) => UsageCode::SourceChanged,
                        _ => UsageCode::SourceUnavailable,
                    })
                })?;
            }
        }
        if paths
            .iter()
            .zip(&entries)
            .any(|(path, entry)| !unchanged(parent, path, entry.as_ref()))
        {
            return Err(failure(database)(UsageCode::SourceChanged));
        }
        Ok(Some(snapshot))
    }
}

pub(super) struct Metadata {
    parents: Read<IndexedParents>,
    conversations: Read<Option<(OwnedFd, Stat)>>,
    lineages: BTreeMap<String, Read<Lineage>>,
}

impl Metadata {
    pub(super) fn new(walk: &mut Walk<'_, '_>, fd: &OwnedFd, base: &Stat) -> Self {
        let index = walk.root.join("conversation_summaries.db");
        let parents = walk
            .metadata_snapshot(fd, base, &index)
            .and_then(|snapshot| {
                let Some(snapshot) = snapshot else {
                    return Ok(IndexedParents::default());
                };
                let connection = sqlite::open(&snapshot)
                    .map_err(|_| failure(&index)(UsageCode::SourceUnavailable))?;
                Ok(indexed_parents(&connection, |id| {
                    !walk.excluded.covers_name(id)
                }))
            });
        let path = walk.root.join("conversations");
        let conversations = walk.admit_metadata(fd, base, &path).and_then(|entry| {
            entry
                .map(|entry| {
                    if FileType::from_raw_mode(entry.stat().st_mode) != FileType::Directory {
                        return Err(failure(&path)(UsageCode::UnsafePath));
                    }
                    open_directory(fd, "conversations", &entry, &path, walk.observe)
                        .map_err(failure(&path))
                })
                .transpose()
        });
        Self {
            parents,
            conversations,
            lineages: BTreeMap::new(),
        }
    }

    fn read_blob(&self, walk: &mut Walk<'_, '_>, id: &str) -> Read<Lineage> {
        let Some((fd, base)) = self.conversations.as_ref().map_err(Clone::clone)? else {
            return Ok(Lineage::default());
        };
        let path = walk.root.join("conversations").join(format!("{id}.db"));
        let Some(snapshot) = walk.metadata_snapshot(fd, base, &path)? else {
            return Ok(Lineage::default());
        };
        let connection =
            sqlite::open(&snapshot).map_err(|_| failure(&path)(UsageCode::SourceUnavailable))?;
        Lineage::read(&connection, id).map_err(|_| failure(&path)(UsageCode::MalformedRecord))
    }

    fn read(&mut self, walk: &mut Walk<'_, '_>, id: &str) -> Read<Lineage> {
        if let Some(saved) = self.lineages.get(id) {
            return saved.clone();
        }
        let parent = match &self.parents {
            Ok(parents) if !walk.excluded.is_empty() && parents.unreadable(id) => {
                return Err(failure(&walk.root.join("conversation_summaries.db"))(
                    UsageCode::MalformedRecord,
                ));
            }
            Ok(parents) => parents.links.get(id).cloned(),
            Err(error) if !walk.excluded.is_empty() => return Err(error.clone()),
            Err(_) => None,
        };
        let result = if parent
            .as_deref()
            .is_some_and(|id| walk.excluded.covers_name(id))
        {
            Ok(Lineage { parent, root: None })
        } else {
            let links = self.read_blob(walk, id);
            let links = if walk.excluded.is_empty() {
                Ok(links.unwrap_or_default())
            } else {
                links
            };
            links.map(|links| links.with_index(parent))
        };
        self.lineages.insert(id.to_owned(), result.clone());
        result
    }

    pub(super) fn visible(&mut self, walk: &mut Walk<'_, '_>, id: &str) -> Option<Lineage> {
        let excluded = walk.excluded;
        if excluded.is_empty() {
            return self.read(walk, id).ok();
        }
        let root = walk.root;
        let ancestor_matches = RefCell::new(ExclusionMatches::default());
        let result = visible_lineage(
            id,
            |current| self.read(walk, current),
            |ancestor| excluded.match_name(ancestor, &mut ancestor_matches.borrow_mut()),
            || failure(root)(UsageCode::MalformedRecord),
        );
        walk.matches.extend(ancestor_matches.into_inner());
        match result {
            Ok(Some(links)) => return Some(links),
            Ok(None) => walk.coverage.note(UsageCode::Excluded, None, None, None),
            Err(failure) => walk.note(failure.code, &failure.path),
        }
        None
    }
}
