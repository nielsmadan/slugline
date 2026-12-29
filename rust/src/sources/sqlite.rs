//! Private snapshots of agent SQLite databases.
//!
//! An agent database is never opened in place: its file and WAL are copied into a private `0700`
//! temporary directory, and the copy is rejected if any sidecar changed during the copy.

use super::{
    DiscoveryLookup, Fingerprint, KnownSource, ParseOptions, PrivateSnapshot, RawSession,
    value::{fingerprint, io},
};
use crate::{
    Agent, DiscoveryContext, Error, Result, SessionKey,
    exclude::{Guard, source_identity},
    hex::hex,
};
use rusqlite::{Connection, OpenFlags, Row, types::ValueRef};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

/// The database file and its `-wal`, `-shm` and `-journal` sidecars, in that order.
pub fn dependencies(database: &Path) -> Vec<PathBuf> {
    ["", "-wal", "-shm", "-journal"]
        .map(|suffix| {
            let mut path = database.as_os_str().to_owned();
            path.push(suffix);
            PathBuf::from(path)
        })
        .into()
}

fn stamp(meta: &fs::Metadata) -> [i128; 7] {
    [
        meta.dev().into(),
        meta.ino().into(),
        meta.len().into(),
        meta.mtime().into(),
        meta.mtime_nsec().into(),
        meta.ctime().into(),
        meta.ctime_nsec().into(),
    ]
}

pub(crate) fn regular(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(Some(m)),
        Ok(_) => Err(Error::InvalidArgument(
            "SQLite dependency is not a regular file".into(),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(path, e)),
    }
}

struct Captured {
    path: PathBuf,
    file: Option<File>,
    inode: Option<(u64, u64)>,
    stamp: Option<[i128; 7]>,
}

const CHANGED_CAPTURE: &str = "SQLite source changed during capture";
const CHANGED_COPY: &str = "SQLite source changed during copy";

fn capture(path: &Path) -> Result<Captured> {
    let before = regular(path)?;
    let before_stamp = before.as_ref().map(stamp);
    let mut inode = None;
    let file = if before_stamp.is_some() {
        let file = File::open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::InvalidArgument(CHANGED_CAPTURE.into())
            } else {
                io(path, e)
            }
        })?;
        let meta = file.metadata().map_err(|e| io(path, e))?;
        if !meta.is_file() || Some(stamp(&meta)) != before_stamp {
            return Err(Error::InvalidArgument(CHANGED_CAPTURE.into()));
        }
        inode = Some((meta.dev(), meta.ino()));
        Some(file)
    } else {
        None
    };
    Ok(Captured {
        path: path.into(),
        file,
        inode,
        stamp: before_stamp,
    })
}

fn unchanged(captured: &Captured) -> Result<bool> {
    let path = regular(&captured.path)?.map(|m| stamp(&m));
    let handle = captured
        .file
        .as_ref()
        .map(|f| f.metadata().map(|m| stamp(&m)))
        .transpose()
        .map_err(|e| io(&captured.path, e))?;
    Ok(path == captured.stamp && handle == captured.stamp)
}

#[cfg(test)]
type Hook = Box<dyn FnOnce()>;

#[cfg(test)]
thread_local! {
    pub(super) static BEFORE_COPY: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
    static FORCE_CLONE_FALLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CLONED_FILES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FALLBACK_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(target_os = "macos")]
fn clone_captured(file: &File, target: &Path) -> bool {
    use std::os::macos::fs::MetadataExt as _;

    const DISALLOWED_FLAGS: u32 = 0x0002 | 0x0004 | 0x0002_0000 | 0x0004_0000 | 0x0010_0000;

    #[cfg(test)]
    if FORCE_CLONE_FALLBACK.get() {
        return false;
    }
    // fclonefileat copies BSD immutable/append flags, which block chmod and cleanup.
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.st_flags() & DISALLOWED_FLAGS != 0 {
        return false;
    }
    rustix::fs::fclonefileat(
        file,
        rustix::fs::CWD,
        target,
        rustix::fs::CloneFlags::NOOWNERCOPY,
    )
    .is_ok()
}

#[cfg(not(target_os = "macos"))]
const fn clone_captured(_file: &File, _target: &Path) -> bool {
    false
}

pub(crate) fn copy_captured(file: &File, target: &Path, length: u64) -> Result<()> {
    let count = if clone_captured(file, target) {
        #[cfg(test)]
        CLONED_FILES.set(CLONED_FILES.get() + 1);
        let meta = fs::symlink_metadata(target).map_err(|e| io(target, e))?;
        if !meta.is_file() {
            return Err(Error::InvalidArgument(CHANGED_COPY.into()));
        }
        fs::set_permissions(target, fs::Permissions::from_mode(0o600))
            .map_err(|e| io(target, e))?;
        meta.len()
    } else {
        #[cfg(test)]
        FALLBACK_COPIES.set(FALLBACK_COPIES.get() + 1);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(target)
            .map_err(|e| io(target, e))?;
        let count = std::io::copy(&mut file.take(length.saturating_add(1)), &mut output)
            .map_err(|e| io(target, e))?;
        output
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| io(target, e))?;
        count
    };
    if count != length {
        return Err(Error::InvalidArgument(CHANGED_COPY.into()));
    }
    Ok(())
}

// Resolve the parent chain so validation catches a symlink retargeted after capture.
fn resolved_database(database: &Path) -> Result<PathBuf> {
    source_identity(&std::path::absolute(database).map_err(|e| io(database, e))?)
}

fn snapshot_prefix_for(identity: &Path) -> String {
    let digest = hex(Sha256::digest(identity.as_os_str().as_encoded_bytes()));
    format!("slugline-snapshot-{digest}-")
}

pub(crate) fn private_snapshot(directory: tempfile::TempDir) -> Result<PrivateSnapshot> {
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .map_err(|e| io(directory.path(), e))?;
    Ok(PrivateSnapshot {
        database: directory.path().join("snapshot.db"),
        directory,
    })
}

pub(crate) fn snapshot_matches(snapshot: &PrivateSnapshot, database: &Path) -> bool {
    snapshot
        .directory
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            resolved_database(database)
                .is_ok_and(|identity| name.starts_with(&snapshot_prefix_for(&identity)))
        })
}

fn attempt(
    database: &Path,
    staging: Option<&Path>,
    guard: Option<&Guard<'_>>,
    copied: &mut dyn FnMut() -> Result<()>,
) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    let paths = dependencies(database);
    if let Some(guard) = guard {
        guard.refresh_paths();
        if hidden_store_paths(guard, &paths, staging) {
            return Err(guard.excluded());
        }
    }
    if let Some(staging) = staging {
        check_staging(staging)?;
    }
    let identity = resolved_database(database)?;
    let before = fingerprint(&paths)?;
    let captured = paths
        .iter()
        .map(|p| capture(p))
        .collect::<Result<Vec<_>>>()?;
    if captured[0].file.is_none() {
        return Err(Error::InvalidArgument("SQLite database is missing".into()));
    }
    if captured[3].stamp.is_some_and(|s| s[2] != 0) {
        return Err(Error::InvalidArgument(
            "SQLite rollback journal requires recovery".into(),
        ));
    }
    if fingerprint(&paths)? != before || resolved_database(database)? != identity {
        return Err(Error::InvalidArgument(CHANGED_CAPTURE.into()));
    }
    if let Some(guard) = guard {
        guard.refresh_paths();
        let hidden_inode = captured
            .iter()
            .filter_map(|source| source.inode)
            .fold(false, |hidden, (dev, ino)| {
                guard.hides_identity(dev, ino) | hidden
            });
        if hidden_inode | guard.hides_any(&dependencies(&identity)) {
            return Err(guard.excluded());
        }
    }
    let prefix = snapshot_prefix_for(&identity);
    let mut builder = tempfile::Builder::new();
    builder.prefix(&prefix);
    let directory = staging
        .map_or_else(|| builder.tempdir(), |staging| builder.tempdir_in(staging))
        .map_err(|e| io(database, e))?;
    let snapshot = Arc::new(private_snapshot(directory)?);
    let destinations = dependencies(&snapshot.database);
    if let Some(guard) = guard
        && guard.hides_any(&destinations)
    {
        return Err(guard.excluded());
    }
    #[cfg(test)]
    if let Some(hook) = BEFORE_COPY.take() {
        hook();
    }
    for (source, target) in captured.iter().zip(&destinations).take(2) {
        if let (Some(file), Some(meta)) = (&source.file, source.stamp) {
            let length = u64::try_from(meta[2])
                .map_err(|_| Error::InvalidArgument("SQLite file is too large".into()))?;
            copy_captured(file, target, length)?;
        }
    }
    copied()?;
    let after = captured.iter().map(unchanged).collect::<Result<Vec<_>>>()?;
    if after.iter().any(|same| !same)
        || fingerprint(&paths)? != before
        || resolved_database(database)? != identity
    {
        return Err(Error::InvalidArgument(CHANGED_COPY.into()));
    }
    Ok((snapshot, before))
}

fn snapshot_with(
    database: &Path,
    staging: Option<&Path>,
    guard: Option<&Guard<'_>>,
    copied: &mut dyn FnMut() -> Result<()>,
) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    match attempt(database, staging, guard, copied) {
        Err(err @ Error::Excluded(_)) => Err(err),
        Err(_) => attempt(database, staging, guard, copied),
        ok => ok,
    }
}

/// Copies `database` and any WAL into a private temporary directory, retrying once on failure.
/// Returns the snapshot and the source fingerprint.
pub fn snapshot(database: &Path) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    snapshot_with(database, None, None, &mut || Ok(()))
}

/// Like [`snapshot`], but creates the private directory inside `staging`, which must be a `0700`
/// directory.
pub fn snapshot_in(database: &Path, staging: &Path) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    check_staging(staging)?;
    snapshot_with(database, Some(staging), None, &mut || Ok(()))
}

fn check_staging(staging: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(staging).map_err(|e| io(staging, e))?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(Error::InvalidArgument(
            "snapshot staging must be a private directory".into(),
        ));
    }
    Ok(())
}

pub(crate) fn transient_change(err: &Error) -> bool {
    matches!(
        err,
        Error::InvalidArgument(message)
            if message == CHANGED_CAPTURE || message == CHANGED_COPY
    )
}

pub(crate) fn guarded_snapshot(
    database: &Path,
    staging: Option<&Path>,
    guard: &Guard<'_>,
) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    if guard.exclusions().is_empty() {
        return snapshot_at(database, staging);
    }
    snapshot_with(database, staging, Some(guard), &mut || Ok(()))
}

pub(crate) fn snapshot_at(
    database: &Path,
    staging: Option<&Path>,
) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    staging.map_or_else(
        || snapshot(database),
        |staging| snapshot_in(database, staging),
    )
}

/// Opens the private snapshot read-write and sets `trusted_schema=OFF` and `query_only=ON`.
pub fn open(snapshot: &PrivateSnapshot) -> Result<Connection> {
    let connection = Connection::open_with_flags(
        &snapshot.database,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(std::time::Duration::from_millis(100))?;
    connection.execute_batch(
        "PRAGMA trusted_schema=OFF; SELECT count(*) FROM sqlite_schema; PRAGMA query_only=ON;",
    )?;
    for path in dependencies(&snapshot.database) {
        if path.exists() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|e| io(&path, e))?;
        }
    }
    Ok(connection)
}

pub(crate) fn require_full_read(agent: Agent, options: &ParseOptions) -> Result<()> {
    if options.start_offset > 0 {
        return Err(Error::InvalidArgument(format!(
            "{agent} sessions cannot be read from a byte offset"
        )));
    }
    if options.start_line > 0
        || options.start_index > 0
        || options.start_malformed > 0
        || options.seed_session.is_some()
    {
        return Err(Error::InvalidArgument(
            "resume counters and seed session require a nonzero start offset".into(),
        ));
    }
    Ok(())
}

pub(crate) fn columns(connection: &Connection, table: &str) -> Result<BTreeSet<String>> {
    Ok(connection
        .prepare("SELECT name FROM pragma_table_info(?)")?
        .query_map([table], |row| row.get(0))?
        .collect::<std::result::Result<_, _>>()?)
}

pub(crate) fn table_exists(connection: &Connection, table: &str) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=?",
        [table],
        |row| row.get::<_, i64>(0),
    )? != 0)
}

pub(crate) fn optional(columns: &BTreeSet<String>, name: &str) -> String {
    if columns.contains(name) {
        name.into()
    } else {
        "NULL".into()
    }
}

pub(crate) fn require(columns: &BTreeSet<String>, names: &[&str], label: &str) -> Result<()> {
    if names.iter().all(|name| columns.contains(*name)) {
        Ok(())
    } else {
        Err(Error::InvalidArgument(format!(
            "{label} has an unsupported schema"
        )))
    }
}

pub(crate) fn key_value(value: ValueRef<'_>) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(number) => number.into(),
        ValueRef::Real(number) => {
            serde_json::Number::from_f64(number).map_or(Value::Null, Value::Number)
        }
        ValueRef::Text(text) => String::from_utf8_lossy(text).into(),
        ValueRef::Blob(blob) => json!({ "blob": hex(Sha256::digest(blob)) }),
    }
}

fn hash_bytes(hasher: &mut Sha256, tag: u8, bytes: &[u8]) {
    hasher.update([tag]);
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

pub(crate) fn hash_row(hasher: &mut Sha256, tag: u8, row: &Row<'_>, count: usize) -> Result<()> {
    hasher.update([tag]);
    for column in 0..count {
        match row.get_ref(column)? {
            ValueRef::Null => hasher.update([0]),
            ValueRef::Integer(number) => {
                hasher.update([1]);
                hasher.update(number.to_le_bytes());
            }
            ValueRef::Real(number) => {
                hasher.update([2]);
                hasher.update(number.to_bits().to_le_bytes());
            }
            ValueRef::Text(bytes) => hash_bytes(hasher, 3, bytes),
            ValueRef::Blob(bytes) => hash_bytes(hasher, 4, bytes),
        }
    }
    Ok(())
}

pub(crate) fn hash_full_row(hasher: &mut Sha256, tag: u8, row: &Row<'_>) -> Result<()> {
    hash_row(hasher, tag, row, row.as_ref().column_count())
}

pub(crate) fn source_name(path: &Path, id: &str) -> String {
    format!("{}#session={id}", path.to_string_lossy())
}

pub(crate) fn change_fingerprint(key: &Value) -> Result<Fingerprint> {
    Ok(Fingerprint {
        signature: hex(Sha256::digest(serde_json::to_string(key)?)),
        title_mark: None,
    })
}

fn hidden_store_paths(guard: &Guard<'_>, paths: &[PathBuf], staging: Option<&Path>) -> bool {
    if guard.exclusions().is_empty() {
        return false;
    }
    guard.hides_any(paths)
        | staging.map_or_else(
            || guard.hides(&std::env::temp_dir()),
            |path| guard.hides(path),
        )
}

pub(crate) fn hidden_store(guard: &Guard<'_>, database: &Path, staging: Option<&Path>) -> bool {
    if guard.exclusions().is_empty() {
        return false;
    }
    hidden_store_paths(guard, &dependencies(database), staging)
}

pub(crate) struct Reader {
    pub(crate) bound: DiscoveryContext,
    pub(crate) staging: Option<PathBuf>,
    pub(crate) agent: Agent,
}

impl Reader {
    fn path(&self) -> &Path {
        match self.agent {
            Agent::Devin => &self.bound.roots.devin_sessions_db,
            Agent::Opencode => &self.bound.roots.opencode_db,
            _ => unreachable!(),
        }
    }

    fn validate(&self, raw: &RawSession, guard: &Guard<'_>) -> Result<()> {
        if guard.exclusions().is_empty() {
            return Ok(());
        }
        let path = self.path();
        let hidden = guard.hides_any(&dependencies(path));
        guard.check_raw(raw)?;
        if hidden {
            return Err(Error::Excluded(guard.met().entries));
        }
        if raw.key.agent != self.agent
            || raw.dependencies != dependencies(path)
            || raw.source != source_name(path, &raw.key.id)
            || raw
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| !snapshot_matches(snapshot, path))
        {
            return Err(Error::InvalidArgument("invalid database session".into()));
        }
        Ok(())
    }

    pub(crate) fn drifted(&self, raw: &RawSession) -> bool {
        !self.bound.exclusions().is_empty()
            && Guard::new(&self.bound)
                .and_then(|guard| self.validate(raw, &guard))
                .is_err()
    }

    pub(crate) fn snapshot_for(
        &self,
        raw: &RawSession,
        guard: &Guard<'_>,
    ) -> Result<Arc<PrivateSnapshot>> {
        self.validate(raw, guard)?;
        match &raw.snapshot {
            Some(snapshot) => Ok(Arc::clone(snapshot)),
            None => Ok(guarded_snapshot(database_of(raw)?, self.staging.as_deref(), guard)?.0),
        }
    }

    pub(crate) fn grouped<'a>(
        &self,
        sessions: &[&'a RawSession],
        guard: &Guard<'_>,
    ) -> Result<Vec<(Arc<PrivateSnapshot>, Vec<&'a RawSession>)>> {
        for raw in sessions {
            self.validate(raw, guard)?;
        }
        let mut fresh = BTreeMap::<PathBuf, Arc<PrivateSnapshot>>::new();
        let mut groups = BTreeMap::<PathBuf, (Arc<PrivateSnapshot>, Vec<&'a RawSession>)>::new();
        for raw in sessions {
            let snapshot = if let Some(snapshot) = &raw.snapshot {
                Arc::clone(snapshot)
            } else {
                let database = database_of(raw)?;
                if let Some(snapshot) = fresh.get(database) {
                    Arc::clone(snapshot)
                } else {
                    let snapshot = guarded_snapshot(database, self.staging.as_deref(), guard)?.0;
                    fresh.insert(database.clone(), Arc::clone(&snapshot));
                    snapshot
                }
            };
            groups
                .entry(snapshot.database.clone())
                .or_insert_with(|| (Arc::clone(&snapshot), Vec::new()))
                .1
                .push(raw);
        }
        Ok(groups.into_values().collect())
    }
}

fn database_of(raw: &RawSession) -> Result<&PathBuf> {
    raw.dependencies.first().ok_or_else(|| {
        Error::InvalidArgument(format!(
            "{} source has no database dependency",
            raw.key.agent
        ))
    })
}

pub(crate) fn unlisted(column: &str) -> String {
    format!(
        "({column} IS NULL OR {column} COLLATE NOCASE NOT IN (SELECT value FROM json_each(?1)))"
    )
}

pub(crate) fn visible(column: &str) -> String {
    format!(
        "{} AND (?2 IS NULL OR {column} COLLATE BINARY=?2)",
        unlisted(column)
    )
}

pub(crate) fn record_ids(
    connection: &Connection,
    table: &str,
    column: &str,
    agent: Agent,
    guard: &Guard<'_>,
    target: Option<&str>,
) -> Result<()> {
    let hidden = guard.ids(agent);
    if hidden == "[]" {
        return Ok(());
    }
    let sql = format!(
        "SELECT {column} FROM {table}
                     WHERE {column} COLLATE NOCASE IN (SELECT value FROM json_each(?1))
                     AND (?2 IS NULL OR {column} COLLATE BINARY=?2)"
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query((hidden, target))?;
    while let Some(row) = rows.next()? {
        guard.lists_id(agent, &row.get::<_, String>(0)?);
    }
    Ok(())
}

pub(crate) fn row_values(row: &Row<'_>) -> std::result::Result<Vec<Value>, rusqlite::Error> {
    (1..row.as_ref().column_count())
        .map(|column| row.get_ref(column).map(key_value))
        .collect::<std::result::Result<Vec<_>, _>>()
}

pub(crate) fn aggregates(
    connection: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<BTreeMap<String, Value>> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query(params)?;
    let mut found = BTreeMap::new();
    while let Some(row) = rows.next()? {
        if let ValueRef::Text(session) = row.get_ref(0)? {
            found.insert(
                String::from_utf8_lossy(session).into_owned(),
                Value::Array(row_values(row)?),
            );
        }
    }
    Ok(found)
}

pub(crate) struct Store<'a> {
    pub(crate) agent: Agent,
    pub(crate) path: &'a Path,
    pub(crate) dependencies: &'a [PathBuf],
    pub(crate) snapshot: &'a Arc<PrivateSnapshot>,
}

/// Builds the raw sessions of one discovered database.
///
/// A session keeps no snapshot when the lookup reuses it and, if the lookup verifies contents,
/// its content hash (computed in one batch by `content_hashes` on the discovery connection) still
/// matches.
pub(crate) fn raw_sessions(
    found: &[(String, Fingerprint)],
    lookup: Option<&dyn DiscoveryLookup>,
    store: &Store<'_>,
    content_hashes: impl FnOnce(&BTreeSet<&str>) -> Result<BTreeMap<String, String>>,
) -> Vec<RawSession> {
    let key = |id: &str| SessionKey {
        agent: store.agent,
        id: id.into(),
    };
    let candidates: BTreeSet<&str> = lookup.map_or_else(BTreeSet::new, |lookup| {
        found
            .iter()
            .filter(|(id, fingerprint)| {
                let candidate = KnownSource {
                    key: key(id),
                    dependencies: store.dependencies.into(),
                    fingerprint: fingerprint.clone(),
                };
                lookup.reuse_snapshot(&source_name(store.path, id), &candidate)
            })
            .map(|(id, _)| id.as_str())
            .collect()
    });
    let verify = lookup.filter(|lookup| lookup.wants_content_verify());
    let hashes = match verify {
        Some(_) if !candidates.is_empty() => content_hashes(&candidates).unwrap_or_default(),
        _ => BTreeMap::new(),
    };
    found
        .iter()
        .map(|(id, fingerprint)| {
            let source = source_name(store.path, id);
            let reusable = candidates.contains(id.as_str())
                && verify.is_none_or(|lookup| {
                    hashes
                        .get(id)
                        .is_some_and(|hash| lookup.verify_content(&source, hash))
                });
            RawSession {
                key: key(id),
                source,
                dependencies: store.dependencies.into(),
                fingerprint: fingerprint.clone(),
                snapshot: (!reusable).then(|| Arc::clone(store.snapshot)),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct CopyMode {
        expect_clone: bool,
        prev_fallback: bool,
        prev_cloned: usize,
        prev_fallback_copies: usize,
    }

    fn clone_supported_in(dir: &Path) -> bool {
        if !cfg!(target_os = "macos") {
            return false;
        }
        let probe_src = dir.join(".clone-probe-src");
        let probe_dst = dir.join(".clone-probe-dst");
        fs::write(&probe_src, b"probe").unwrap();
        let file = File::open(&probe_src).unwrap();
        let prev = FORCE_CLONE_FALLBACK.replace(false);
        let ok = clone_captured(&file, &probe_dst);
        FORCE_CLONE_FALLBACK.set(prev);
        let _ = fs::remove_file(&probe_dst);
        let _ = fs::remove_file(&probe_src);
        ok
    }

    impl CopyMode {
        fn enter(fallback: bool, dir: &Path) -> Self {
            let expect_clone = !fallback && clone_supported_in(dir);
            let prev_fallback = FORCE_CLONE_FALLBACK.replace(fallback);
            let prev_cloned = CLONED_FILES.replace(0);
            let prev_fallback_copies = FALLBACK_COPIES.replace(0);
            Self {
                expect_clone,
                prev_fallback,
                prev_cloned,
                prev_fallback_copies,
            }
        }

        fn assert_at_least(&self, min: usize, context: &str) {
            if self.expect_clone {
                assert!(
                    CLONED_FILES.get() >= min && FALLBACK_COPIES.get() == 0,
                    "{context}: expected >= {min} clones and 0 fallbacks, got cloned={} fallback={}",
                    CLONED_FILES.get(),
                    FALLBACK_COPIES.get()
                );
            } else {
                assert!(
                    FALLBACK_COPIES.get() >= min && CLONED_FILES.get() == 0,
                    "{context}: expected >= {min} fallbacks and 0 clones, got cloned={} fallback={}",
                    CLONED_FILES.get(),
                    FALLBACK_COPIES.get()
                );
            }
        }
    }

    impl Drop for CopyMode {
        fn drop(&mut self) {
            FORCE_CLONE_FALLBACK.set(self.prev_fallback);
            CLONED_FILES.set(self.prev_cloned);
            FALLBACK_COPIES.set(self.prev_fallback_copies);
        }
    }

    struct BeforeCopyGuard;

    impl BeforeCopyGuard {
        fn arm(hook: impl FnOnce() + 'static) -> Self {
            BEFORE_COPY.set(Some(Box::new(hook)));
            Self
        }

        fn assert_consumed(self) {
            let _ = self;
            assert!(
                BEFORE_COPY.take().is_none(),
                "expected BEFORE_COPY hook to run"
            );
        }
    }

    impl Drop for BeforeCopyGuard {
        fn drop(&mut self) {
            let _ = BEFORE_COPY.take();
        }
    }

    type DirSnapshot = Vec<(String, [i128; 7], u32)>;

    fn snapshot_dir(dir: &Path) -> DirSnapshot {
        let mut items: DirSnapshot = fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let meta = fs::symlink_metadata(entry.path()).unwrap();
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    stamp(&meta),
                    meta.permissions().mode() & 0o777,
                )
            })
            .collect();
        items.sort();
        items
    }

    fn private_staging(dir: &Path) -> PathBuf {
        let staging = dir.join("staging");
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        staging
    }

    fn assert_dir_empty(dir: &Path) {
        let entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert!(
            entries.is_empty(),
            "leftover entries in {}: {entries:?}",
            dir.display()
        );
    }

    fn assert_mode(path: &Path, expected: u32) {
        assert_eq!(
            fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777,
            expected,
            "mode mismatch for {}",
            path.display()
        );
    }

    fn assert_snapshot_files_private(database: &Path) {
        for file in dependencies(database) {
            if fs::symlink_metadata(&file).is_ok() {
                assert_mode(&file, 0o600);
            }
        }
    }

    fn guarded_ctx(
        home: &Path,
        sessions: BTreeSet<SessionKey>,
        paths: impl IntoIterator<Item = PathBuf>,
    ) -> DiscoveryContext {
        DiscoveryContext::new(crate::resolve_roots(home, &BTreeMap::new()).unwrap(), 0)
            .with_exclusions(crate::Exclusions::new(sessions, paths).unwrap())
    }

    fn sqlite_fixture(name: &str) -> String {
        fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/sqlite")
                .join(name),
        )
        .unwrap()
    }

    #[test]
    fn copy_rejects_appends_and_truncations_after_capture() {
        for fallback in [false, true] {
            for (initial, append) in [
                (b"original".as_slice(), true),
                (b"original", false),
                (b"", true),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let mode = CopyMode::enter(fallback, dir.path());
                let path = dir.path().join("source.db");
                fs::write(&path, initial).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
                let captured = capture(&path).unwrap();
                let writer = fs::OpenOptions::new()
                    .append(append)
                    .write(true)
                    .open(&path)
                    .unwrap();
                if append {
                    std::io::Write::write_all(&mut &writer, b"appended").unwrap();
                } else {
                    writer.set_len(2).unwrap();
                }
                let target = dir.path().join("private.db");
                let result = copy_captured(
                    captured.file.as_ref().unwrap(),
                    &target,
                    initial.len() as u64,
                );
                assert!(
                    matches!(result, Err(Error::InvalidArgument(message)) if message == CHANGED_COPY)
                );
                assert_mode(&target, 0o600);
                assert!(!unchanged(&captured).unwrap());
                mode.assert_at_least(1, "copy_rejects_appends_and_truncations");
            }
        }
    }

    #[test]
    fn copy_captured_handles_zero_byte_file_and_rejects_preexisting_target() {
        for fallback in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mode = CopyMode::enter(fallback, dir.path());
            let empty = dir.path().join("empty.db-wal");
            fs::write(&empty, b"").unwrap();
            fs::set_permissions(&empty, fs::Permissions::from_mode(0o644)).unwrap();
            let captured = capture(&empty).unwrap();
            let target = dir.path().join("private.db-wal");
            copy_captured(captured.file.as_ref().unwrap(), &target, 0).unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"");
            assert_mode(&target, 0o600);
            mode.assert_at_least(1, "zero_byte_copy");

            let existing = dir.path().join("existing.db");
            fs::write(&existing, b"keep-me").unwrap();
            let src = dir.path().join("src.db");
            fs::write(&src, b"new-data").unwrap();
            let captured = capture(&src).unwrap();
            let err = copy_captured(captured.file.as_ref().unwrap(), &existing, 8).unwrap_err();
            assert!(matches!(err, Error::Io { .. }));
            assert_eq!(fs::read(&existing).unwrap(), b"keep-me");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn immutable_and_append_flagged_sources_fall_back_and_clean_up() {
        use std::process::Command;

        struct FlagReset(PathBuf, &'static str);
        impl Drop for FlagReset {
            fn drop(&mut self) {
                let _ = Command::new("/usr/bin/chflags")
                    .args([self.1, &self.0.to_string_lossy()])
                    .status();
            }
        }

        for (set_flag, clear_flag) in [("uchg", "nouchg"), ("uappnd", "nouappnd")] {
            let dir = tempfile::tempdir().unwrap();
            let store = dir.path().join("store");
            fs::create_dir(&store).unwrap();
            let staging = private_staging(dir.path());
            let db_path = store.join("locked.db");
            {
                let conn = Connection::open(&db_path).unwrap();
                conn.execute_batch("CREATE TABLE items(v INT); INSERT INTO items VALUES(11);")
                    .unwrap();
            }
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
            let status = Command::new("/usr/bin/chflags")
                .args([set_flag, &db_path.to_string_lossy()])
                .status()
                .unwrap();
            assert!(status.success(), "chflags {set_flag} failed");
            let _reset = FlagReset(db_path.clone(), clear_flag);

            let ctx = guarded_ctx(dir.path(), BTreeSet::new(), [dir.path().join("unrelated")]);
            let guard = Guard::new(&ctx).unwrap();
            let mode = CopyMode::enter(false, &staging);
            let (snap, _) = guarded_snapshot(&db_path, Some(&staging), &guard).unwrap();
            assert_mode(&snap.database, 0o600);
            assert_eq!(CLONED_FILES.get(), 0);
            assert_eq!(FALLBACK_COPIES.get(), 1);
            let conn = open(&snap).unwrap();
            assert_eq!(
                conn.query_row("SELECT v FROM items", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                11
            );
            drop(conn);
            drop(snap);
            assert_dir_empty(&staging);
            drop(mode);
        }
    }

    #[test]
    fn guarded_copy_uses_the_captured_file_after_path_replacement() {
        for fallback in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mode = CopyMode::enter(fallback, dir.path());
            let path = dir.path().join("source.db");
            let hidden = dir.path().join("hidden.db");
            let target = dir.path().join("private.db");
            fs::write(&path, b"original").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            fs::write(&hidden, b"replaced").unwrap();
            let captured = capture(&path).unwrap();
            fs::remove_file(&path).unwrap();
            symlink(hidden, &path).unwrap();
            copy_captured(captured.file.as_ref().unwrap(), &target, 8).unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"original");
            assert_mode(&target, 0o600);
            assert!(unchanged(&captured).is_err());
            mode.assert_at_least(1, "guarded_copy_path_replacement");
        }
    }

    #[test]
    fn a_guarded_snapshot_copies_the_captured_file() {
        for fallback in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("source.db");
            let hidden = dir.path().join("hidden.db");
            let staging = private_staging(dir.path());
            let mode = CopyMode::enter(fallback, &staging);
            fs::write(&path, b"original").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            fs::write(&hidden, b"replaced").unwrap();
            let ctx = guarded_ctx(dir.path(), BTreeSet::new(), [hidden.clone()]);
            let guard = Guard::new(&ctx).unwrap();
            let replaced = path.clone();
            let hook = BeforeCopyGuard::arm(move || {
                fs::remove_file(&replaced).unwrap();
                symlink(hidden, replaced).unwrap();
            });
            let mut copies = Vec::new();
            let result = snapshot_with(&path, Some(&staging), Some(&guard), &mut || {
                let folder = fs::read_dir(&staging).unwrap().next().unwrap().unwrap();
                copies.push(fs::read(folder.path().join("snapshot.db")).unwrap());
                Ok(())
            });
            hook.assert_consumed();
            assert!(matches!(result, Err(Error::Excluded(_))));
            assert_eq!(copies, [b"original"]);
            assert_dir_empty(&staging);
            mode.assert_at_least(1, "a_guarded_snapshot_copies_the_captured_file");
        }
    }

    #[test]
    fn a_change_after_the_copy_rejects_the_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE events(value); INSERT INTO events VALUES(1);",
        )
        .unwrap();
        let result = attempt(&path, None, None, &mut || {
            db.execute("INSERT INTO events VALUES(2)", [])?;
            Ok(())
        });
        assert!(matches!(result, Err(Error::InvalidArgument(message)) if message == CHANGED_COPY));
    }

    #[test]
    fn churn_retries_once_and_rejects_second_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE events(value); INSERT INTO events VALUES(1);",
        )
        .unwrap();
        let mut calls = 0;
        let result = snapshot_with(&path, None, None, &mut || {
            calls += 1;
            db.execute("INSERT INTO events VALUES(?)", [calls])?;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(calls, 2);
    }

    #[test]
    fn a_retry_checks_the_new_target_before_copying_it() {
        let dir = tempfile::tempdir().unwrap();
        let allowed = dir.path().join("allowed");
        let hidden = dir.path().join("hidden");
        let alias = dir.path().join("current");
        for folder in [&allowed, &hidden] {
            fs::create_dir(folder).unwrap();
            fs::write(folder.join("db"), b"data").unwrap();
        }
        symlink(&allowed, &alias).unwrap();
        let ctx = guarded_ctx(dir.path(), BTreeSet::new(), [hidden.clone()]);
        let guard = Guard::new(&ctx).unwrap();
        let mut calls = 0;
        let result = snapshot_with(&alias.join("db"), None, Some(&guard), &mut || {
            calls += 1;
            fs::remove_file(&alias).unwrap();
            symlink(&hidden, &alias).unwrap();
            Ok(())
        });
        assert!(matches!(result, Err(Error::Excluded(_))));
        assert_eq!(calls, 1);
        assert_eq!(&guard.met().entries, ctx.exclusions());
    }

    #[test]
    fn a_single_change_retries_with_new_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE events(value); INSERT INTO events VALUES(1);",
        )
        .unwrap();
        let mut calls = 0;
        let (copy, _) = snapshot_with(&path, None, None, &mut || {
            calls += 1;
            if calls == 1 {
                db.execute("INSERT INTO events VALUES(2)", [])?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(
            open(&copy)
                .unwrap()
                .query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }

    #[test]
    fn journal_appearance_and_replacement_invalidate_capture() {
        for change in ["journal", "replacement", "shm"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("source.db");
            Connection::open(&path)
                .unwrap()
                .execute_batch("CREATE TABLE events(value);")
                .unwrap();
            let result = attempt(&path, None, None, &mut || {
                match change {
                    "journal" => fs::write(dependencies(&path)[3].clone(), b"journal").unwrap(),
                    "shm" => fs::write(dependencies(&path)[2].clone(), b"shared").unwrap(),
                    _ => {
                        let other = dir.path().join("replacement.db");
                        fs::copy(&path, &other).unwrap();
                        fs::rename(other, &path).unwrap();
                    }
                }
                Ok(())
            });
            assert!(result.is_err(), "{change}");
        }
    }

    #[test]
    fn staging_must_be_private_and_hosts_the_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE events(value);")
            .unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            snapshot_in(&path, &staging),
            Err(Error::InvalidArgument(_))
        ));
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        let (copy, _) = snapshot_in(&path, &staging).unwrap();
        assert!(copy.database.starts_with(&staging));
    }

    #[test]
    fn unguarded_snapshots_clone_and_fall_back_cleanly() {
        for fallback in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let store = dir.path().join("store");
            fs::create_dir(&store).unwrap();
            let staging = private_staging(dir.path());
            let db_path = store.join("wal.db");
            let writer = Connection::open(&db_path).unwrap();
            writer
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                     CREATE TABLE items(v INT);
                     INSERT INTO items VALUES(99);",
                )
                .unwrap();
            let wal = dependencies(&db_path)[1].clone();
            assert!(wal.exists());
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
            fs::set_permissions(&wal, fs::Permissions::from_mode(0o644)).unwrap();
            let before = snapshot_dir(&store);

            let mode = CopyMode::enter(fallback, &staging);
            for use_staging in [false, true] {
                let (snap, _) = if use_staging {
                    snapshot_in(&db_path, &staging).unwrap()
                } else {
                    snapshot(&db_path).unwrap()
                };
                assert_mode(snap.directory.path(), 0o700);
                assert_snapshot_files_private(&snap.database);
                let conn = open(&snap).unwrap();
                assert_snapshot_files_private(&snap.database);
                assert_eq!(
                    conn.query_row("SELECT v FROM items", [], |r| r.get::<_, i64>(0))
                        .unwrap(),
                    99
                );
                assert!(conn.execute("INSERT INTO items VALUES(1)", []).is_err());
            }
            mode.assert_at_least(4, "unguarded_snapshots");
            assert_eq!(snapshot_dir(&store), before);
            assert_dir_empty(&staging);
            drop(writer);
        }
    }

    #[test]
    fn readonly_and_wal_snapshots_enforce_private_modes_and_leave_source_untouched() {
        for fallback in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let store = dir.path().join("store");
            fs::create_dir(&store).unwrap();
            let staging = private_staging(dir.path());
            let mode = CopyMode::enter(fallback, &staging);
            let ctx = guarded_ctx(dir.path(), BTreeSet::new(), [dir.path().join("unrelated")]);
            let guard = Guard::new(&ctx).unwrap();

            let ro_path = store.join("readonly.db");
            {
                let conn = Connection::open(&ro_path).unwrap();
                conn.execute_batch("CREATE TABLE items(v INT); INSERT INTO items VALUES(7);")
                    .unwrap();
            }
            fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o444)).unwrap();
            let before_ro = snapshot_dir(&store);
            {
                let (snap, _) = guarded_snapshot(&ro_path, Some(&staging), &guard).unwrap();
                assert_mode(snap.directory.path(), 0o700);
                assert_mode(&snap.database, 0o600);
                let conn = open(&snap).unwrap();
                assert_snapshot_files_private(&snap.database);
                assert_eq!(
                    conn.query_row("SELECT v FROM items", [], |r| r.get::<_, i64>(0))
                        .unwrap(),
                    7
                );
            }
            assert_eq!(snapshot_dir(&store), before_ro);
            assert_dir_empty(&staging);

            let wal_path = store.join("active.db");
            let writer = Connection::open(&wal_path).unwrap();
            writer
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                     CREATE TABLE items(v INT);
                     INSERT INTO items VALUES(42);",
                )
                .unwrap();
            let wal = dependencies(&wal_path)[1].clone();
            assert!(wal.exists());
            fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o644)).unwrap();
            fs::set_permissions(&wal, fs::Permissions::from_mode(0o644)).unwrap();
            let before_wal = snapshot_dir(&store);
            {
                let (snap, _) = guarded_snapshot(&wal_path, Some(&staging), &guard).unwrap();
                assert_mode(snap.directory.path(), 0o700);
                assert_snapshot_files_private(&snap.database);
                let conn = open(&snap).unwrap();
                assert_snapshot_files_private(&snap.database);
                assert_eq!(
                    conn.query_row("SELECT v FROM items", [], |r| r.get::<_, i64>(0))
                        .unwrap(),
                    42
                );
            }
            assert_eq!(snapshot_dir(&store), before_wal);
            assert_dir_empty(&staging);
            drop(writer);
            mode.assert_at_least(3, "readonly_and_wal_snapshots");
        }
    }

    fn parse_single(
        reader: &dyn crate::sources::Source,
        raw: &RawSession,
    ) -> crate::sources::ParsedSession {
        let mut entries = Vec::new();
        let parsed = reader
            .parse(raw, &ParseOptions::default(), None, &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        assert_eq!(entries.len(), 1);
        parsed
    }

    fn reader_env(
        sessions: BTreeSet<SessionKey>,
    ) -> (tempfile::TempDir, PathBuf, PathBuf, DiscoveryContext) {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let home = base.join("home");
        fs::create_dir(&home).unwrap();
        let staging = private_staging(&base);
        let ctx = guarded_ctx(&home, sessions, [base.join("unrelated-excluded")]).with_indexing();
        (dir, base, staging, ctx)
    }

    const AG_HIDDEN: &str = "11111111-1111-4111-8111-111111111111";
    const AG_VISIBLE: &str = "22222222-2222-4222-8222-222222222222";
    const AG_CHILD: &str = "33333333-3333-4333-8333-333333333333";

    fn init_ag_conv_db(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
             CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB);
             INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
        )
        .unwrap();
        conn
    }

    fn setup_ag_store(root: &Path) -> (PathBuf, (Connection, Connection, Connection)) {
        let ag_convs = root.join("conversations");
        fs::create_dir_all(&ag_convs).unwrap();
        let ag_sum_conn = Connection::open(root.join("conversation_summaries.db")).unwrap();
        ag_sum_conn
            .execute_batch(&format!(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE conversation_summaries(
                     conversation_id TEXT PRIMARY KEY,
                     title TEXT,
                     step_count INTEGER,
                     last_modified_time TEXT,
                     workspace_uris TEXT,
                     parent_conversation_id TEXT
                 );
                 INSERT INTO conversation_summaries VALUES('{AG_VISIBLE}','Visible',1,'2026-11-16T00:00:00Z','[\"file:///fixture/p\"]',NULL);
                 INSERT INTO conversation_summaries VALUES('{AG_CHILD}','Child',1,'2026-11-16T00:00:00Z','[\"file:///fixture/p\"]',NULL);",
            ))
            .unwrap();
        let ag_vis_conn = init_ag_conv_db(&ag_convs.join(format!("{AG_VISIBLE}.db")));
        let ag_child_conn = init_ag_conv_db(&ag_convs.join(format!("{AG_CHILD}.db")));
        let mut parent_blob = vec![0x32, u8::try_from(AG_HIDDEN.len()).unwrap()];
        parent_blob.extend_from_slice(AG_HIDDEN.as_bytes());
        ag_child_conn
            .execute(
                "INSERT INTO trajectory_metadata_blob VALUES('main', ?1)",
                [parent_blob.as_slice()],
            )
            .unwrap();
        assert!(dependencies(&ag_convs.join(format!("{AG_VISIBLE}.db")))[1].exists());
        (ag_convs, (ag_sum_conn, ag_vis_conn, ag_child_conn))
    }

    #[test]
    fn antigravity_reader_clones_and_falls_back() {
        use crate::sources::{Source, antigravity::Antigravity};

        for fallback in [false, true] {
            let (_dir, _base, staging, ctx) = reader_env(BTreeSet::from([SessionKey {
                agent: Agent::Antigravity,
                id: AG_HIDDEN.into(),
            }]));
            let (ag_convs, conns) = setup_ag_store(&ctx.roots.antigravity_data);
            let ag_before = snapshot_dir(&ag_convs);
            let ag_root_before = snapshot_dir(&ctx.roots.antigravity_data);
            {
                let mode = CopyMode::enter(fallback, &staging);
                let reader = Antigravity::with_staging(&ctx, &staging);
                let inv = reader.inventory(&ctx, None, None).unwrap();
                assert_eq!(inv.discovery.diagnostics, []);
                assert!(inv.matches.left_out);
                let ids: Vec<_> = inv
                    .discovery
                    .sessions
                    .iter()
                    .map(|s| s.key.id.as_str())
                    .collect();
                assert_eq!(ids, [AG_VISIBLE]);
                assert!(parse_single(&reader, &inv.discovery.sessions[0]).complete);
                mode.assert_at_least(6, "antigravity_reader");
            }
            assert_eq!(snapshot_dir(&ag_convs), ag_before);
            assert_eq!(snapshot_dir(&ctx.roots.antigravity_data), ag_root_before);
            assert_dir_empty(&staging);
            drop(conns);
        }
    }

    #[test]
    fn antigravity_usage_clones_and_falls_back() {
        use crate::usage::{UsageAdmission, UsageSource, read_usage_with_exclusions};

        for fallback in [false, true] {
            let (_dir, base, staging, ctx) = reader_env(BTreeSet::from([SessionKey {
                agent: Agent::Antigravity,
                id: AG_HIDDEN.into(),
            }]));
            let (ag_convs, conns) = setup_ag_store(&ctx.roots.antigravity_data);
            let excl_file = base.join("exclude.json");
            fs::write(
                &excl_file,
                format!(
                    "{{\"version\":1,\"sessions\":[\"antigravity:{AG_HIDDEN}\"],\"paths\":[]}}"
                ),
            )
            .unwrap();
            for id in [AG_VISIBLE, AG_CHILD] {
                let logs = ctx
                    .roots
                    .antigravity_data
                    .join(format!("brain/{id}/.system_generated/logs"));
                fs::create_dir_all(&logs).unwrap();
                fs::write(
                    logs.join("transcript.jsonl"),
                    "{\"type\":\"PLANNER_RESPONSE\",\"input_tokens\":5,\"output_tokens\":2}\n",
                )
                .unwrap();
            }
            let ag_before = snapshot_dir(&ag_convs);
            let ag_root_before = snapshot_dir(&ctx.roots.antigravity_data);
            {
                let mode = CopyMode::enter(fallback, &staging);
                let source = UsageSource {
                    agent: Agent::Antigravity,
                    root: ctx.roots.antigravity_data.clone(),
                    admission: UsageAdmission::Exclusive,
                };
                let outcome = read_usage_with_exclusions(&[source], &excl_file).unwrap();
                assert!(outcome.matches.left_out);
                assert_eq!(outcome.read.facts.len(), 1);
                assert_eq!(outcome.read.facts[0].session.id, AG_VISIBLE);
                mode.assert_at_least(4, "antigravity_usage");
            }
            assert_eq!(snapshot_dir(&ag_convs), ag_before);
            assert_eq!(snapshot_dir(&ctx.roots.antigravity_data), ag_root_before);
            drop(conns);
        }
    }

    #[test]
    fn cursor_reader_clones_and_falls_back() {
        use crate::sources::{Source, cursor::Cursor};

        for fallback in [false, true] {
            let (_dir, _base, staging, ctx) = reader_env(BTreeSet::new());
            let cursor_transcript = ctx
                .roots
                .cursor_projects
                .join("proj/agent-transcripts/cur-1/cur-1.jsonl");
            fs::create_dir_all(cursor_transcript.parent().unwrap()).unwrap();
            fs::write(
                &cursor_transcript,
                "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"hello cursor\"}]}}\n",
            )
            .unwrap();
            let cursor_chat_dir = ctx.roots.cursor_chats.join("hash/cur-1");
            fs::create_dir_all(&cursor_chat_dir).unwrap();
            fs::write(cursor_chat_dir.join("meta.json"), "{}").unwrap();
            let cursor_meta_hex = hex(serde_json::json!({"name": "Cursor DB title"}).to_string());
            let cursor_db = cursor_chat_dir.join("store.db");
            let cursor_conn = Connection::open(&cursor_db).unwrap();
            cursor_conn
                .execute_batch(&format!(
                    "PRAGMA journal_mode=WAL;
                     CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
                     INSERT INTO meta VALUES('0', '{cursor_meta_hex}');"
                ))
                .unwrap();
            assert!(dependencies(&cursor_db)[1].exists());
            let cursor_before = snapshot_dir(&cursor_chat_dir);
            {
                let mode = CopyMode::enter(fallback, &staging);
                let reader = Cursor::with_staging(&ctx, &staging);
                let inv = reader.inventory(&ctx, None, None).unwrap();
                assert_eq!(inv.discovery.diagnostics, []);
                assert_eq!(inv.discovery.sessions.len(), 1);
                let parsed = parse_single(&reader, &inv.discovery.sessions[0]);
                assert!(parsed.complete);
                assert_eq!(parsed.session.title.as_deref(), Some("Cursor DB title"));
                mode.assert_at_least(2, "cursor_reader");
            }
            assert_eq!(snapshot_dir(&cursor_chat_dir), cursor_before);
            assert_dir_empty(&staging);
            drop(cursor_conn);
        }
    }

    #[test]
    fn devin_reader_clones_and_falls_back() {
        use crate::sources::{Source, devin::Devin};

        for fallback in [false, true] {
            let (_dir, _base, staging, ctx) = reader_env(BTreeSet::from([SessionKey {
                agent: Agent::Devin,
                id: "devin-hidden".into(),
            }]));
            let devin_dir = ctx.roots.devin_sessions_db.parent().unwrap();
            fs::create_dir_all(devin_dir).unwrap();
            let devin_conn = Connection::open(&ctx.roots.devin_sessions_db).unwrap();
            devin_conn
                .execute_batch(&sqlite_fixture("devin-schema.sql"))
                .unwrap();
            devin_conn
                .execute_batch(
                    "INSERT INTO sessions VALUES('devin-visible','/fixture','Devin title',1786356000,1786356300,1,0);
                     INSERT INTO sessions VALUES('devin-hidden','/fixture','Secret',1786356000,1786356300,1,0);
                     INSERT INTO message_nodes VALUES(1,'devin-visible',1,NULL,'{\"role\":\"user\",\"content\":\"hello devin\",\"metadata\":{\"created_at\":\"2026-08-10T10:00:00Z\",\"is_user_input\":true,\"telemetry\":{\"source\":\"user\"}}}',1786356001,'{}');
                     INSERT INTO message_nodes VALUES(2,'devin-hidden',1,NULL,'{\"role\":\"user\",\"content\":\"secret\",\"metadata\":{\"created_at\":\"2026-08-10T10:00:00Z\",\"is_user_input\":true,\"telemetry\":{\"source\":\"user\"}}}',1786356001,'{}');",
                )
                .unwrap();
            assert!(dependencies(&ctx.roots.devin_sessions_db)[1].exists());
            let devin_before = snapshot_dir(devin_dir);
            {
                let mode = CopyMode::enter(fallback, &staging);
                let reader = Devin::with_staging(&ctx, &staging);
                let inv = reader.inventory(&ctx, None, None).unwrap();
                assert_eq!(inv.discovery.diagnostics, []);
                assert!(inv.matches.left_out);
                let ids: Vec<_> = inv
                    .discovery
                    .sessions
                    .iter()
                    .map(|s| s.key.id.as_str())
                    .collect();
                assert_eq!(ids, ["devin-visible"]);
                assert!(parse_single(&reader, &inv.discovery.sessions[0]).complete);
                mode.assert_at_least(2, "devin_reader");
            }
            assert_eq!(snapshot_dir(devin_dir), devin_before);
            assert_dir_empty(&staging);
            drop(devin_conn);
        }
    }

    #[test]
    fn opencode_reader_clones_and_falls_back() {
        use crate::sources::{Source, opencode::Opencode};

        for fallback in [false, true] {
            let (_dir, _base, staging, ctx) = reader_env(BTreeSet::from([SessionKey {
                agent: Agent::Opencode,
                id: "oc-hidden".into(),
            }]));
            let oc_dir = ctx.roots.opencode_db.parent().unwrap();
            fs::create_dir_all(oc_dir).unwrap();
            let oc_conn = Connection::open(&ctx.roots.opencode_db).unwrap();
            oc_conn
                .execute_batch(&sqlite_fixture("opencode-schema.sql"))
                .unwrap();
            oc_conn
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                     INSERT INTO kv VALUES('migration.v1-v2','{\"phase\":\"completed\"}',1,1);
                     INSERT INTO session_v2(id,directory,path,title,time_created,time_updated) VALUES('oc-visible','/fixture','','OpenCode title',1786356000000,1786356300000);
                     INSERT INTO session_v2(id,directory,path,title,time_created,time_updated) VALUES('oc-hidden','/fixture','','Secret',1786356000000,1786356300000);
                     INSERT INTO session_message(id,session_id,type,seq,time_created,time_updated,data) VALUES('m1','oc-visible','user',1,1786356001000,1786356001000,'{\"text\":\"hello opencode\",\"time\":{\"created\":1786356001000}}');
                     INSERT INTO session_message(id,session_id,type,seq,time_created,time_updated,data) VALUES('m2','oc-hidden','user',1,1786356001000,1786356001000,'{\"text\":\"secret\",\"time\":{\"created\":1786356001000}}');",
                )
                .unwrap();
            assert!(dependencies(&ctx.roots.opencode_db)[1].exists());
            let oc_before = snapshot_dir(oc_dir);
            {
                let mode = CopyMode::enter(fallback, &staging);
                let reader = Opencode::with_staging(&ctx, &staging);
                let inv = reader.inventory(&ctx, None, None).unwrap();
                assert_eq!(inv.discovery.diagnostics, []);
                assert!(inv.matches.left_out);
                let ids: Vec<_> = inv
                    .discovery
                    .sessions
                    .iter()
                    .map(|s| s.key.id.as_str())
                    .collect();
                assert_eq!(ids, ["oc-visible"]);
                assert!(parse_single(&reader, &inv.discovery.sessions[0]).complete);
                mode.assert_at_least(2, "opencode_reader");
            }
            assert_eq!(snapshot_dir(oc_dir), oc_before);
            assert_dir_empty(&staging);
            drop(oc_conn);
        }
    }
}
